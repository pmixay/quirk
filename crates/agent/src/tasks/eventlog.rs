//! Event log queries (e.g. Security 1102 / System 104 "log cleared",
//! service state changes, time changes) plus per-channel record counts and
//! oldest-record time.

use quirk_proto::msg::{EventLogResult, EventLogSpec, EventRecord};

use crate::progress::TaskCtx;
use crate::util;

pub fn collect(spec: &EventLogSpec, ctx: &TaskCtx) -> Result<EventLogResult, String> {
    imp::collect(spec, ctx)
}

/// XPath filter for one query.
pub fn build_xpath(ids: &[u32], provider: Option<&str>, max_age_hours: u32) -> String {
    let mut conds: Vec<String> = Vec::new();
    if !ids.is_empty() {
        let ors: Vec<String> = ids.iter().take(64).map(|i| format!("EventID={i}")).collect();
        conds.push(format!("({})", ors.join(" or ")));
    }
    if let Some(p) = provider.filter(|p| !p.is_empty()) {
        let p = p.replace('\'', "");
        conds.push(format!("Provider[@Name='{p}']"));
    }
    if max_age_hours > 0 {
        conds.push(format!("TimeCreated[timediff(@SystemTime) <= {}]", max_age_hours as u64 * 3_600_000));
    }
    if conds.is_empty() {
        "*".into()
    } else {
        format!("*[System[{}]]", conds.join(" and "))
    }
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

fn attr_value(tag: &str, attr: &str) -> Option<String> {
    for q in ['\'', '"'] {
        let pat = format!("{attr}={q}");
        if let Some(i) = tag.find(&pat) {
            let rest = &tag[i + pat.len()..];
            let end = rest.find(q)?;
            return Some(unescape(&rest[..end]));
        }
    }
    None
}

/// Finds the first `<tag ...>` and returns the opening tag text.
fn open_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let pat = format!("<{tag}");
    let mut from = 0;
    while let Some(i) = xml[from..].find(&pat) {
        let start = from + i;
        let after = xml.as_bytes().get(start + pat.len()).copied();
        if matches!(after, Some(b' ') | Some(b'>') | Some(b'/') | Some(b'\t') | Some(b'\r') | Some(b'\n')) {
            let end = xml[start..].find('>')? + start;
            return Some(&xml[start..=end]);
        }
        from = start + pat.len();
    }
    None
}

fn element_text(xml: &str, tag: &str) -> Option<String> {
    let open = open_tag(xml, tag)?;
    if open.ends_with("/>") {
        return Some(String::new());
    }
    let start = xml.find(open)? + open.len();
    let end = xml[start..].find(&format!("</{tag}>"))? + start;
    Some(unescape(xml[start..end].trim()))
}

/// Parses the rendered event XML into an [`EventRecord`].
pub fn parse_event_xml(xml: &str, channel: &str) -> Option<EventRecord> {
    let provider = open_tag(xml, "Provider").and_then(|t| attr_value(t, "Name")).unwrap_or_default();
    let event_id = element_text(xml, "EventID")?.parse().ok()?;
    let time = open_tag(xml, "TimeCreated").and_then(|t| attr_value(t, "SystemTime")).and_then(|s| util::parse_iso8601_utc(&s))?;
    let mut data = Vec::new();
    // <EventData><Data Name='x'>v</Data>...
    if let Some(ed_start) = xml.find("<EventData") {
        let ed_end = xml[ed_start..].find("</EventData>").map(|e| e + ed_start).unwrap_or(xml.len());
        let mut rest = &xml[ed_start..ed_end];
        while let Some(i) = rest.find("<Data") {
            rest = &rest[i..];
            let Some(tag_end) = rest.find('>') else { break };
            let tag = &rest[..=tag_end];
            let name = attr_value(tag, "Name").unwrap_or_default();
            if tag.ends_with("/>") {
                data.push((name, String::new()));
                rest = &rest[tag_end + 1..];
                continue;
            }
            let body = &rest[tag_end + 1..];
            let Some(close) = body.find("</Data>") else { break };
            data.push((name, unescape(body[..close].trim())));
            rest = &body[close..];
            if data.len() >= 64 {
                break;
            }
        }
    }
    // <UserData><Wrapper><Leaf>v</Leaf>...</Wrapper></UserData>
    if let Some(ud_start) = xml.find("<UserData>") {
        let ud_end = xml[ud_start..].find("</UserData>").map(|e| e + ud_start).unwrap_or(xml.len());
        let body = &xml[ud_start + "<UserData>".len()..ud_end];
        let mut rest = body;
        while let Some(i) = rest.find('<') {
            rest = &rest[i + 1..];
            if rest.starts_with('/') {
                continue;
            }
            let Some(gt) = rest.find('>') else { break };
            let head = &rest[..gt];
            let name = head.split_whitespace().next().unwrap_or("").trim_end_matches('/').to_string();
            let after = &rest[gt + 1..];
            if head.ends_with('/') {
                continue;
            }
            if let Some(lt) = after.find('<') {
                if after[lt..].starts_with(&format!("</{name}>")) {
                    data.push((name, unescape(after[..lt].trim())));
                }
            }
            if data.len() >= 64 {
                break;
            }
        }
    }
    Some(EventRecord { channel: channel.to_string(), provider, event_id, time_unix: time, data })
}

#[cfg(windows)]
mod imp {
    use super::*;
    use crate::win::wide;
    use quirk_proto::msg::ChannelInfo;
    use std::collections::HashSet;
    use windows_sys::Win32::System::EventLog::{
        EvtClose, EvtGetChannelConfigProperty, EvtGetLogInfo, EvtNext, EvtOpenChannelConfig, EvtOpenLog, EvtQuery, EvtRender,
        EVT_HANDLE, EVT_VARIANT,
    };

    const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
    const EVT_QUERY_FORWARD: u32 = 0x100;
    const EVT_QUERY_REVERSE: u32 = 0x200;
    const EVT_QUERY_TOLERATE_ERRORS: u32 = 0x1000;
    const EVT_RENDER_EVENT_XML: u32 = 1;
    const EVT_OPEN_CHANNEL_PATH: u32 = 1;
    const EVT_LOG_NUMBER_OF_LOG_RECORDS: i32 = 5;
    const EVT_CHANNEL_CONFIG_ENABLED: i32 = 0;

    struct Evt(EVT_HANDLE);
    impl Drop for Evt {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    EvtClose(self.0);
                }
            }
        }
    }

    fn render_xml(ev: EVT_HANDLE) -> Option<String> {
        let mut used = 0u32;
        let mut props = 0u32;
        unsafe { EvtRender(0, ev, EVT_RENDER_EVENT_XML, 0, std::ptr::null_mut(), &mut used, &mut props) };
        if used == 0 || used > 4 << 20 {
            return None;
        }
        let mut buf = vec![0u16; (used as usize).div_ceil(2) + 1];
        if unsafe {
            EvtRender(0, ev, EVT_RENDER_EVENT_XML, (buf.len() * 2) as u32, buf.as_mut_ptr() as *mut _, &mut used, &mut props)
        } == 0
        {
            return None;
        }
        Some(crate::win::from_wide(&buf))
    }

    /// Runs a query and calls `f` for each rendered event until it returns false.
    fn query(channel: &str, xpath: &str, flags: u32, mut f: impl FnMut(&str) -> bool) -> Result<(), String> {
        let h = unsafe { EvtQuery(0, wide(channel).as_ptr(), wide(xpath).as_ptr(), EVT_QUERY_CHANNEL_PATH | EVT_QUERY_TOLERATE_ERRORS | flags) };
        if h == 0 {
            return Err(format!("{channel}: EvtQuery failed ({})", crate::win::last_error()));
        }
        let h = Evt(h);
        loop {
            let mut events = [0isize; 16];
            let mut returned = 0u32;
            if unsafe { EvtNext(h.0, events.len() as u32, events.as_mut_ptr(), 2000, 0, &mut returned) } == 0 {
                return Ok(());
            }
            let handles: Vec<Evt> = events[..returned as usize].iter().map(|&e| Evt(e)).collect();
            for ev in &handles {
                if let Some(xml) = render_xml(ev.0) {
                    if !f(&xml) {
                        return Ok(());
                    }
                }
            }
        }
    }

    fn channel_info(channel: &str) -> ChannelInfo {
        let mut info = ChannelInfo { channel: channel.to_string(), ..Default::default() };
        let log = unsafe { EvtOpenLog(0, wide(channel).as_ptr(), EVT_OPEN_CHANNEL_PATH) };
        if log != 0 {
            let log = Evt(log);
            let mut v: EVT_VARIANT = unsafe { std::mem::zeroed() };
            let mut used = 0u32;
            if unsafe { EvtGetLogInfo(log.0, EVT_LOG_NUMBER_OF_LOG_RECORDS, std::mem::size_of::<EVT_VARIANT>() as u32, &mut v, &mut used) } != 0 {
                info.record_count = Some(unsafe { v.Anonymous.UInt64Val });
            }
        }
        let cfg = unsafe { EvtOpenChannelConfig(0, wide(channel).as_ptr(), 0) };
        if cfg != 0 {
            let cfg = Evt(cfg);
            let mut v: EVT_VARIANT = unsafe { std::mem::zeroed() };
            let mut used = 0u32;
            if unsafe {
                EvtGetChannelConfigProperty(cfg.0, EVT_CHANNEL_CONFIG_ENABLED, 0, std::mem::size_of::<EVT_VARIANT>() as u32, &mut v, &mut used)
            } != 0
            {
                info.enabled = Some(unsafe { v.Anonymous.BooleanVal } != 0);
            }
        }
        let _ = query(channel, "*", EVT_QUERY_FORWARD, |xml| {
            info.oldest_record_unix = open_tag(xml, "TimeCreated").and_then(|t| attr_value(t, "SystemTime")).and_then(|s| util::parse_iso8601_utc(&s));
            false
        });
        info
    }

    pub fn collect(spec: &EventLogSpec, ctx: &TaskCtx) -> Result<EventLogResult, String> {
        let mut res = EventLogResult::default();
        let max = if spec.max_per_query == 0 { usize::MAX } else { spec.max_per_query as usize };
        let mut channels: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        let n = spec.queries.len().max(1);
        for (i, q) in spec.queries.iter().enumerate() {
            if ctx.cancelled() {
                break;
            }
            ctx.set(((i * 100) / n) as u32, format!("reading event log {}", q.channel));
            if seen.insert(q.channel.to_lowercase()) {
                channels.push(q.channel.clone());
            }
            let xpath = build_xpath(&q.event_ids, q.provider.as_deref(), q.max_age_hours);
            let mut count = 0usize;
            if let Err(e) = query(&q.channel, &xpath, EVT_QUERY_REVERSE, |xml| {
                if let Some(r) = parse_event_xml(xml, &q.channel) {
                    res.events.push(r);
                    count += 1;
                }
                count < max && !ctx.cancelled()
            }) {
                res.errors.push(e);
            }
        }
        for c in channels {
            res.channels.push(channel_info(&c));
        }
        Ok(res)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn collect(_spec: &EventLogSpec, _ctx: &TaskCtx) -> Result<EventLogResult, String> {
        Err(crate::tasks::UNSUPPORTED.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xpath() {
        assert_eq!(
            build_xpath(&[1102, 104], Some("Microsoft-Windows-Eventlog"), 24),
            "*[System[(EventID=1102 or EventID=104) and Provider[@Name='Microsoft-Windows-Eventlog'] and TimeCreated[timediff(@SystemTime) <= 86400000]]]"
        );
        assert_eq!(build_xpath(&[], None, 0), "*");
    }

    #[test]
    fn parse_xml() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Eventlog' Guid='{fc65ddd8}'/><EventID>1102</EventID><TimeCreated SystemTime='2024-01-01T00:00:00.0000000Z'/></System><UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserSid>S-1-5-21</SubjectUserSid><SubjectUserName>bob &amp; co</SubjectUserName></LogFileCleared></UserData></Event>"#;
        let r = parse_event_xml(xml, "Security").unwrap();
        assert_eq!(r.event_id, 1102);
        assert_eq!(r.provider, "Microsoft-Windows-Eventlog");
        assert_eq!(r.time_unix, 1_704_067_200);
        assert!(r.data.contains(&("SubjectUserName".into(), "bob & co".into())));

        let xml2 = r#"<Event><System><Provider Name="Service Control Manager"/><EventID Qualifiers="16384">7040</EventID><TimeCreated SystemTime="2024-01-01T00:00:10Z"/></System><EventData><Data Name="param1">SysMain</Data><Data Name="param2">auto start</Data><Data Name="empty"/></EventData></Event>"#;
        let r2 = parse_event_xml(xml2, "System").unwrap();
        assert_eq!(r2.event_id, 7040);
        assert_eq!(r2.data[0], ("param1".into(), "SysMain".into()));
        assert_eq!(r2.data[2], ("empty".into(), "".into()));
    }
}
