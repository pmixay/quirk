let __reqCounter = 0;
window.__bridgePending = {};

function escHtml(s) {
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

window.__onBridgeResult = function(reqId, resultStr) {
    const resolve = window.__bridgePending[reqId];
    if (resolve) {
        delete window.__bridgePending[reqId];
        resolve(resultStr);
    }
};

setInterval(function() {
    const keys = Object.keys(window.__bridgePending);
    if (keys.length > 20) {
        for (let i = 0; i < keys.length - 10; i++) {
            delete window.__bridgePending[keys[i]];
        }
    }
}, 30000);

function copyText(text) {
    navigator.clipboard.writeText(text).then(function() {
        toast('copied: ' + text.substring(0, 60), 'success', 1500);
    }).catch(function() {
        toast('copy failed', 'error');
    });
}

function closeApp() {
    bridge('close_app').catch(function(){});
}

async function bridge(method, params = {}) {
    await window.__bridgeReady;
    const py = window.pyBridge;
    if (!py) {
        return { error: 'bridge unavailable — run the desktop app (desktop_pyqt.py), not the page directly' };
    }
    if (py.jsLog) py.jsLog('bridge call: ' + method);
    const reqId = 'r' + (++__reqCounter);
    const raw = await new Promise((resolve, reject) => {
        window.__bridgePending[reqId] = resolve;
        var timer = setTimeout(function() {
            if (window.__bridgePending[reqId]) {
                delete window.__bridgePending[reqId];
                reject(new Error('bridge timeout (600s)'));
            }
        }, 600000);
        try {
            if (py.jsLog) py.jsLog('setting __pyReq');
            window.__pyReq = JSON.stringify({ req_id: reqId, args: { method, params } });
        } catch (e) {
            clearTimeout(timer);
            delete window.__bridgePending[reqId];
            if (py.jsLog) py.jsLog('callAsync THREW: ' + e.message + ' | stack: ' + (e.stack || '').substring(0, 200));
            reject(e);
        }
    });
    try {
        return JSON.parse(raw);
    } catch (parseErr) {
        if (py.jsLog) py.jsLog('JSON.parse failed: raw type=' + typeof raw + ' val=' + String(raw).substring(0, 200));
        throw parseErr;
    }
}

const scanResults = { memory: null, mods: null, bam: null, filecheck: null, tools: null };
const scanLoading = { memory: false, mods: false, bam: false, filecheck: false, tools: false };

const views = {
    dashboard: renderDashboard,
    memory: renderMemory,
    tools: renderTools,
    mods: renderMods,
    bam: renderBam,
    registry: renderFileCheck,
};
let currentView = 'dashboard';
let _currentScanView = null;

function switchView(name) {
    hideProgress();
    document.querySelectorAll('.sidebar-item').forEach(el => el.classList.remove('active'));
    const item = document.querySelector(`.sidebar-item[data-view="${name}"]`);
    if (item) item.classList.add('active');
    currentView = name;
    const main = document.getElementById('mainContent');
    main.innerHTML = '<div style="text-align:center;padding:40px;color:var(--text-muted);">loading...</div>';

    const renderFn = views[name];
    if (!renderFn) return;
    renderFn();

    const nameMap = { memory: 'memory', mods: 'mods', bam: 'bam', registry: 'filecheck' };
    const key = nameMap[name];
    if (!key) return;

    if (scanResults[key]) {
        const renderers = {
            memory: renderMemoryResults,
            mods: renderModsResults,
            bam: renderBamResults,
            filecheck: renderFileCheckResults,
        };
        if (renderers[key]) renderers[key](scanResults[key]);
    } else if (scanLoading[key]) {
        const loadingMsg = { memory: 'scanning memory in background...', mods: 'scanning mods in background...', bam: 'parsing BAM in background...', filecheck: 'scanning files in background...' };
        const elId = { memory: 'memResults', mods: 'modResults', bam: 'bamResults', filecheck: 'fcResults' };
        const el = document.getElementById(elId[key]);
        if (el) el.innerHTML = `<div style="color:var(--text-muted);padding:20px;text-align:center;">${loadingMsg[key]}</div>`;
    }
}

let _progressTimer = null;

function showProgress(pct, msg) {
    if (_currentScanView && _currentScanView !== currentView) return;
    if (typeof pct !== 'number' || !isFinite(pct)) pct = 0;
    pct = Math.max(0, Math.min(pct, 100));

    let el = document.getElementById('_progress');
    if (!el) {
        el = document.createElement('div');
        el.id = '_progress';
        el.className = 'progress-overlay';
        el.innerHTML = '<div class="progress-card"><div class="progress-label"></div><div class="progress-track"><div class="progress-bar"></div></div><div class="progress-pct"></div></div>';
        document.body.appendChild(el);
        requestAnimationFrame(() => el.classList.add('active'));
    }

    el.querySelector('.progress-label').textContent = msg || '';
    el.querySelector('.progress-bar').style.width = pct + '%';
    el.querySelector('.progress-pct').textContent = Math.round(pct) + '%';

    if (pct >= 100) {
        clearTimeout(_progressTimer);
        _progressTimer = setTimeout(hideProgress, 800);
    }
}

function hideProgress() {
    const el = document.getElementById('_progress');
    if (el) {
        el.classList.remove('active');
        setTimeout(() => el.remove(), 400);
    }
}

window.__onBridgeEvent = function(event, data) {
    if (event === 'progress') {
        showProgress(data.percent, data.message);
    }
};

window.__bridgeReady.then(function() {
    if (window.pyBridge && pyBridge.progressUpdated) {
        try { pyBridge.progressUpdated.connect(function(pct, msg) { showProgress(pct, msg); }); } catch(e) {}
    }
    setInterval(function() {
        if (!_currentScanView || !window.pyBridge || !window.pyBridge.call) return;
        try {
            var raw = window.pyBridge.call(JSON.stringify({ method: 'get_progress', params: {} }));
            if (raw) {
                var p = JSON.parse(raw);
                if (p && typeof p.percent === 'number') showProgress(p.percent, p.message || '');
            }
        } catch(e) {}
    }, 400);
});

function toast(msg, type = 'info', duration = 4000) {
    const container = document.getElementById('toastContainer');
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    const icons = { success: '✓', warning: '!', error: '✕', info: 'i' };
    el.innerHTML = `<span class="toast-icon">${icons[type] || 'i'}</span><span class="toast-msg">${msg}</span>`;
    container.appendChild(el);
    setTimeout(() => {
        el.style.animation = 'fadeOut 0.3s ease-out forwards';
        setTimeout(() => el.remove(), 300);
    }, duration);
}

function openModal(title, bodyHtml) {
    let overlay = document.getElementById('_modal');
    if (!overlay) {
        overlay = document.createElement('div');
        overlay.id = '_modal';
        overlay.className = 'modal-overlay';
        overlay.innerHTML = `<div class="modal">
            <div class="modal-header"><span class="modal-title"></span><button class="modal-close" onclick="closeModal()">✕</button></div>
            <div class="modal-body"></div>
            <div class="modal-footer"><button class="btn btn-secondary btn-sm" onclick="closeModal()">close</button></div>
        </div>`;
        overlay.addEventListener('click', e => { if (e.target === overlay) closeModal(); });
        document.body.appendChild(overlay);
    }
    overlay.querySelector('.modal-title').textContent = title;
    overlay.querySelector('.modal-body').innerHTML = bodyHtml;
    overlay.classList.add('active');
}

function closeModal() {
    const el = document.getElementById('_modal');
    if (el) el.classList.remove('active');
}

function renderDashResults(dlls, tools) {
    const statsEl = document.getElementById('dashStats');
    if (!statsEl) return;
    const toolCount = tools ? Object.values(tools).filter(t => t.installed).length : 0;
    statsEl.innerHTML = `
        <div class="stat-card"><div class="stat-value">${dlls.dlls_count || 0}</div><div class="stat-label">Files scanned</div></div>
        <div class="stat-card"><div class="stat-value">${dlls.suspicious_count || 0}</div><div class="stat-label">Suspicious DLLs</div></div>
        <div class="stat-card"><div class="stat-value">${toolCount}</div><div class="stat-label">Tools installed</div></div>
        <div class="stat-card"><div class="stat-value">${(dlls.deleted_count || 0)}</div><div class="stat-label">Deleted DLLs</div></div>`;
}

async function runFullScan() {
    if (scanLoading.dashboard) return;
    scanLoading.dashboard = true;
    _currentScanView = currentView;
    showProgress(5, 'scanning DLLs...');
    
    try {
        const dlls = await bridge('scan_dlls');
        const tools = await bridge('tool_status');
        scanResults.tools = tools;
        scanResults.dlls = dlls;
        renderDashResults(dlls, tools);
        toast('full scan complete', 'success');
    } catch (e) { toast('scan failed: ' + (e.message || String(e)), 'error'); }
    scanLoading.dashboard = false;
    
    hideProgress();
}

async function renderDashboard() {
    const main = document.getElementById('mainContent');
    main.innerHTML = `
        <div class="main-header view-enter">
            <div><h1 class="main-title">Dashboard</h1><p class="main-subtitle" id="sysInfo">loading system info...</p></div>
            <div style="display:flex;gap:8px;">
                <button class="btn btn-primary" onclick="runFullScan()">scan all</button>
            </div>
        </div>
        <div class="stats-grid view-enter" id="dashStats">
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Files scanned</div></div>
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Suspicious DLLs</div></div>
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Tools installed</div></div>
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Deleted DLLs</div></div>
        </div>
        <div class="card view-enter">
            <div class="card-header"><span class="card-title">Quick Actions</span></div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
                <button class="btn btn-primary" onclick="switchView('memory')">memory forensics</button>
                <button class="btn btn-secondary" onclick="switchView('mods')">check mods</button>
                <button class="btn btn-secondary" onclick="switchView('tools')">tool catalog</button>
                <button class="btn btn-ghost" onclick="switchView('registry')">filecheck</button>
            </div>
        </div>`;

    try {
        const info = await bridge('system_info');
        const el = document.getElementById('sysInfo');
        if (el) el.textContent = `${info.os} · ${info.architecture} · ${info.platform}`;
    } catch (e) {}

    if (scanResults.dlls && scanResults.tools) {
        renderDashResults(scanResults.dlls, scanResults.tools);
    } else {
        const statsEl = document.getElementById('dashStats');
        if (statsEl) statsEl.innerHTML = '<div class="progress" style="grid-column:1/-1;"><div class="progress-fill indeterminate"></div></div>';
        try {
            const dlls = await bridge('scan_dlls');
            const tools = await bridge('tool_status');
            scanResults.dlls = dlls;
            scanResults.tools = tools;
            renderDashResults(dlls, tools);
        } catch (e) {}
    }
}

async function renderMemory() {
    const main = document.getElementById('mainContent');
    main.innerHTML = `
        <div class="main-header view-enter">
            <div><h1 class="main-title">Memory Forensics</h1><p class="main-subtitle">Ocean-style cheat detection — modules, signatures, injection</p></div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
                <button class="btn btn-primary" onclick="runMemoryForensics()">scan memory</button>
            </div>
        </div>
        <div class="stats-grid view-enter" id="memStats">
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Java processes</div></div>
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Modules</div></div>
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Sig findings</div></div>
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Risk</div></div>
        </div>
        <div class="card view-enter" style="flex:1;overflow-y:auto;">
            <div class="card-header"><span class="card-title">Forensic Details</span></div>
            <div id="memResults"><div style="color:var(--text-muted);padding:20px;text-align:center;">click "scan memory" to start</div></div>
        </div>`;
}

function renderMemoryResults(data) {
    if (!document.getElementById('memResults')) return;
    if (data.error) {
        document.getElementById('memResults').innerHTML = `<div style="color:var(--error);padding:16px;">${data.error}</div>`;
        return;
    }
    const findings = data.findings || [];
    const jps = data.java_processes || [];
    const totalMods = findings.length ? findings.reduce((a,f)=>a + (f.modules||[]).length, 0) : 0;
    const totalSigs = findings.length ? findings.reduce((a,f)=>a + (f.memory_findings||[]).length, 0) : 0;

    document.getElementById('memStats').innerHTML = `
        <div class="stat-card"><div class="stat-value">${jps.length}</div><div class="stat-label">Java processes</div></div>
        <div class="stat-card"><div class="stat-value">${totalMods}</div><div class="stat-label">Modules</div></div>
        <div class="stat-card"><div class="stat-value">${totalSigs}</div><div class="stat-label">Sig findings</div></div>
        <div class="stat-card"><div class="stat-value" style="color:${data.overall_risk === 'critical' ? 'var(--error)' : data.overall_risk === 'high' ? 'var(--warning)' : 'var(--success)'};">${data.overall_risk}</div><div class="stat-label">Risk</div></div>`;

    if (!jps.length) {
        document.getElementById('memResults').innerHTML = '<div style="color:var(--text-muted);padding:20px;">no Java processes found</div>';
        toast('memory forensics — no Java processes', 'info');
        return;
    }

    let html = `<div style="font:var(--font-caption);color:var(--text-muted);margin-bottom:8px;">${data.timestamp} · ${data.cheat_detected ? '<span class="badge badge-error">cheat detected</span>' : '<span class="badge badge-success">clean</span>'}</div>`;
    html += `<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;">
        <button class="btn btn-sm btn-secondary" onclick="copyCheatNames()">copy names</button>
        <button class="btn btn-sm btn-secondary" onclick="copyCheatSizes()">copy sizes</button>
        <button class="btn btn-sm btn-secondary" onclick="copyCheatConfigs()">copy configs</button>
        <button class="btn btn-sm btn-ghost" onclick="exportReport()">export JSON</button>
    </div>`;

    findings.forEach(proc => {
        const det = proc.cheat_detected;
        html += `<div class="card" style="margin-bottom:12px;">
            <div class="card-header"><span class="card-title">PID ${proc.pid} — ${escHtml(proc.name)}</span>
                <span class="badge ${det ? 'badge-error' : 'badge-success'}">${det ? 'DETECTED' : 'CLEAN'}</span>
            </div>`;

        const mods = proc.modules || [];
        html += `<details style="margin-bottom:8px;"><summary style="cursor:pointer;font:var(--font-caption);">Modules (${mods.length})</summary>`;
        if (mods.length) {
            html += '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Base</th><th>Size</th></tr></thead><tbody>';
            mods.slice(0, 50).forEach(m => {
                html += `<tr><td>${escHtml(m.name)}</td><td style="font-size:11px;">${escHtml(m.base)}</td><td>${(m.size/1024).toFixed(0)} KB <span class="btn-copy" onclick="copyText('${(m.size/1024).toFixed(0)} KB')"></span></td></tr>`;
            });
            if (mods.length > 50) html += `<tr><td colspan="3" style="color:var(--text-muted);">... ${mods.length-50} more</td></tr>`;
            html += '</tbody></table></div>';
        }
        html += '</details>';

        const memFinds = proc.memory_findings || [];
        if (memFinds.length) {
            const cats = {};
            memFinds.forEach(h => { cats[h.category] = (cats[h.category]||0) + 1; });
            html += `<details style="margin-bottom:8px;"><summary style="cursor:pointer;font:var(--font-caption);color:var(--error);">Memory signatures (${memFinds.length})</summary>`;
            html += '<div style="display:flex;flex-wrap:wrap;gap:4px;margin:8px 0;">';
            for (const [cat, count] of Object.entries(cats)) {
                html += `<span class="badge badge-error">${cat}: ${count}</span>`;
            }
            html += '</div>';
            html += '<div class="table-wrap"><table><thead><tr><th>Category</th><th>Signature</th><th>Address</th></tr></thead><tbody>';
            memFinds.slice(0, 100).forEach(h => {
                html += `<tr><td><span class="badge badge-error" style="font-size:10px;">${escHtml(h.category)}</span></td><td style="font-size:12px;">${escHtml(h.signature)}</td><td style="font-size:11px;">${escHtml(h.address)}</td></tr>`;
            });
            if (memFinds.length > 100) html += `<tr><td colspan="3" style="color:var(--text-muted);">... ${memFinds.length-100} more</td></tr>`;
            html += '</tbody></table></div></details>';
        }

        const hidden = proc.hidden_modules || [];
        if (hidden.length) {
            html += `<details style="margin-bottom:8px;"><summary style="cursor:pointer;font:var(--font-caption);color:var(--error);">Hidden modules (${hidden.length})</summary>`;
            html += '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Base</th><th>Size</th></tr></thead><tbody>';
            hidden.forEach(h => {
                html += `<tr><td style="color:var(--error);">${escHtml(h.name)}</td><td style="font-size:11px;">${escHtml(h.base)}</td><td>${(h.size/1024).toFixed(0)} KB <span class="btn-copy" onclick="copyText('${(h.size/1024).toFixed(0)} KB')"></span></td></tr>`;
            });
            html += '</tbody></table></div></details>';
        }

        const inject = proc.injection_indicators || [];
        if (inject.length) {
            html += `<details style="margin-bottom:8px;"><summary style="cursor:pointer;font:var(--font-caption);color:var(--warning);">Injection indicators (${inject.length})</summary>`;
            inject.forEach(ind => {
                const riskColor = ind.risk === 'critical' ? 'var(--error)' : ind.risk === 'high' ? 'var(--warning)' : 'var(--accent)';
                html += `<div class="item-row"><div class="item-row-main"><div class="item-row-name">${escHtml(ind.type)}</div><div class="item-row-meta">${escHtml(ind.address || '')} · size: ${ind.size || '?'}</div></div><span class="badge badge-warning">${escHtml(ind.risk)}</span></div>`;
            });
            html += '</details>';
        }

        const agents = proc.java_agent || [];
        if (agents.length) {
            html += `<details style="margin-bottom:8px;"><summary style="cursor:pointer;font:var(--font-caption);color:var(--warning);">Java agents (${agents.length})</summary>`;
            agents.forEach(a => {
                html += `<div class="item-row"><div class="item-row-main"><div class="item-row-name">${escHtml(a.term)}</div><div class="item-row-meta">${escHtml(a.command_line || '')}</div></div><span class="badge badge-warning">${escHtml(a.risk)}</span></div>`;
            });
            html += '</details>';
        }
        html += '</div>';
    });

    document.getElementById('memResults').innerHTML = html;
    const level = data.cheat_detected ? 'error' : 'success';
    toast(`memory forensics — ${data.overall_risk} risk`, level);
}

function _buildCheatText(data) {
    const findings = data.findings || [];
    const lines = [];
    findings.forEach(p => {
        (p.memory_findings || []).forEach(f => {
            lines.push(`${f.signature} | ${f.category} | ${f.address}`);
        });
        (p.hidden_modules || []).forEach(m => {
            lines.push(`HIDDEN: ${m.name} | base=${m.base} | size=${m.size}`);
        });
        (p.injection_indicators || []).forEach(i => {
            lines.push(`INJECT: ${i.type} | ${i.address} | risk=${i.risk}`);
        });
        (p.java_agent || []).forEach(a => {
            lines.push(`AGENT: ${a.term} | risk=${a.risk} | ${a.command_line}`);
        });
    });
    return lines;
}

function copyCheatNames() {
    const asArray = v => Array.isArray(v) ? v : (v ? [v] : []);
    const names = [];
    if (currentView === 'mods' && scanResults.mods && scanResults.mods.Cheats) {
        asArray(scanResults.mods.Cheats).forEach(c => names.push(c.Name || c.FileName || 'unknown'));
    } else if (scanResults.memory) {
        (scanResults.memory.findings || []).forEach(p => {
            (p.memory_findings || []).forEach(f => { if (!names.includes(f.signature)) names.push(f.signature); });
            (p.hidden_modules || []).forEach(m => { if (!names.includes(m.name)) names.push(m.name); });
        });
    }
    if (!names.length) { toast('no cheat names found', 'warning'); return; }
    const text = names.join(' | ');
    navigator.clipboard.writeText(text).then(() => toast(`copied ${names.length} names`, 'success')).catch(() => toast('copy failed', 'error'));
}

function copyCheatSizes() {
    const data = scanResults.memory;
    if (!data) { toast('no scan results', 'warning'); return; }
    const sizes = [];
    (data.findings || []).forEach(p => {
        (p.modules || []).forEach(m => { sizes.push('size:' + m.size); });
        (p.hidden_modules || []).forEach(m => { sizes.push('size:' + m.size); });
    });
    const text = sizes.join('|') || 'no modules found';
    navigator.clipboard.writeText(text).then(() => toast(`copied ${sizes.length} sizes`, 'success')).catch(() => toast('copy failed', 'error'));
}

function copyCheatConfigs() {
    const data = scanResults.memory;
    if (!data) { toast('no scan results', 'warning'); return; }
    const lines = [];
    (data.findings || []).forEach(p => {
        (p.java_agent || []).forEach(a => {
            lines.push(`TERM: ${a.term}`);
            lines.push(`CMD: ${a.command_line}`);
            lines.push(`RISK: ${a.risk}`);
            lines.push('');
        });
        (p.injection_indicators || []).forEach(i => {
            lines.push(`TYPE: ${i.type}`);
            lines.push(`ADDR: ${i.address} | SIZE: ${i.size}`);
            lines.push(`RISK: ${i.risk}`);
            lines.push('');
        });
    });
    const text = lines.join('\n') || 'no configs found';
    navigator.clipboard.writeText(text).then(() => toast(`copied configs`, 'success')).catch(() => toast('copy failed', 'error'));
}

async function exportReport() {
    const data = scanResults.memory;
    if (!data) { toast('no scan results', 'warning'); return; }
    toast('exporting...', 'info');
    const r = await bridge('export_report', { data });
    if (r.error) { toast(r.error, 'error'); return; }
    toast('exported to ' + r.path, 'success');
}

async function runMemoryForensics() {
    if (scanLoading.memory) return;
    scanLoading.memory = true;
    _currentScanView = currentView;
    showProgress(5, 'starting memory forensics...');
    
    toast('running memory forensics...', 'info');
    document.getElementById('memResults').innerHTML = '<div style="color:var(--text-muted);padding:12px;text-align:center;">scanning Java processes — this may take a minute...</div>';
    try {
        const data = await bridge('memory_forensics', { scan_minecraft_only: false });
        scanResults.memory = data;
        if (currentView === 'memory') renderMemoryResults(data);
        toast('memory forensics complete', 'success');
    } catch (e) {
        toast('memory forensics failed: ' + (e.message || String(e)), 'error');
        document.getElementById('memResults').innerHTML = `<div style="color:var(--error);padding:16px;">scan failed: ${e.message || String(e)}</div>`;
    } finally {
        scanLoading.memory = false;
        _currentScanView = null;
        hideProgress();
    }
}

function renderToolGrid(tabId, tabs, status) {
    const tabsEl = document.getElementById('toolTabs');
    if (!tabsEl) return;
    tabsEl.innerHTML = Object.keys(tabs).map((k, i) =>
        `<button class="tab ${k === tabId ? 'active' : ''}" onclick="renderTools('${k}')">${tabs[k].label}</button>`
    ).join('');

    const grid = document.getElementById('toolGrid');
    const tab = tabs[tabId];
    if (!tab) { grid.innerHTML = ''; return; }

    grid.innerHTML = tab.tools.map(t => {
        const st = status[t.id] || {};
        return `<div class="tool-card">
            <div class="tool-card-name">${t.name}</div>
            <div class="tool-card-desc">${t.desc}</div>
            <div class="tool-card-actions">
                <button class="btn btn-sm btn-primary" onclick="installTool('${t.id}')" ${st.installed ? 'disabled' : ''}>install</button>
                <button class="btn btn-sm btn-secondary" onclick="runTool('${t.id}')" ${st.installed ? '' : 'disabled'}>run</button>
                <span class="tool-card-status ${st.installed ? 'badge badge-success' : 'badge badge-info'}">${st.installed ? 'installed' : 'not installed'}</span>
            </div>
        </div>`;
    }).join('');
}

async function renderTools(tabId) {
    tabId = tabId || 'tab_0';
    const main = document.getElementById('mainContent');
    main.innerHTML = `
        <div class="main-header view-enter">
            <div><h1 class="main-title">Tool Catalog</h1><p class="main-subtitle">Forensic utilities by category</p></div>
            <button class="btn btn-sm btn-ghost" onclick="refreshTools()">refresh</button>
        </div>
        <div class="tabs view-enter" id="toolTabs"></div>
        <div class="tool-grid view-enter" id="toolGrid"><div style="grid-column:1/-1;padding:20px;"><div class="progress"><div class="progress-fill indeterminate"></div></div></div></div>`;

    const data = await bridge('tool_catalog');
    if (!scanResults.tools) scanResults.tools = await bridge('tool_status');
    if (currentView !== 'tools') return;
    const tabs = data.tabs || {};
    if (data.error) {
        const tabsEl = document.getElementById('toolTabs');
        if (tabsEl) tabsEl.innerHTML = `<div style="color:var(--error);padding:16px;">${data.error}</div>`;
        return;
    }
    renderToolGrid(tabId, tabs, scanResults.tools);
}

async function refreshTools() {
    scanResults.tools = await bridge('tool_status');
    await renderTools();
}

async function installTool(id) {
    showProgress(10, 'downloading tool...');
    
    toast('installing...', 'info');
    try {
        const r = await bridge('tool_install', { id });
        if (r.error) { toast(r.error, 'error'); return; }
        toast('installed', 'success');
        scanResults.tools = await bridge('tool_status');
        await renderTools();
    } catch (e) {
        toast('install failed: ' + (e.message || String(e)), 'error');
    } finally {
        hideProgress();
    }
}

async function runTool(id) {
    toast('launching ' + id + '...', 'info', 2000);
    const r = await bridge('tool_run', { id });
    if (r.error) { toast(r.error, 'error', 6000); return; }
    if (r.status === 'extracted') { toast(r.note || 'extracted', 'warning', 5000); return; }
    toast('launched', 'success');
}

async function renderMods() {
    const main = document.getElementById('mainContent');
    main.innerHTML = `
        <div class="main-header view-enter">
            <div><h1 class="main-title">CheckMods</h1><p class="main-subtitle">Minecraft mod cheat scanner</p></div>
            <button class="btn btn-primary" onclick="runModScan()">scan mods</button>
        </div>
        <div class="stats-grid view-enter" id="modStats">
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Known cheats</div></div>
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Renamed</div></div>
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Unknown</div></div>
            <div class="stat-card"><div class="stat-value">-</div><div class="stat-label">Total mods</div></div>
        </div>
        <div class="card view-enter" style="flex:1;overflow-y:auto;">
            <div class="card-header"><span class="card-title">Results</span></div>
            <div id="modResults"><div style="color:var(--text-muted);padding:20px;text-align:center;">click "scan mods" to start</div></div>
        </div>`;
}

function renderModsResults(data) {
    if (!document.getElementById('modResults')) return;
    if (data.error) {
        document.getElementById('modResults').innerHTML = `<div style="color:var(--error);padding:16px;">${data.error}</div>`;
        return;
    }

    const asArray = v => Array.isArray(v) ? v : (v ? [v] : []);
    const stats = data.Stats || {};
    const cheats = asArray(data.Cheats);
    const renamed = asArray(data.Renamed);
    const xaero = asArray(data.XaeroMinimap25);
    const unknown = asArray(data.Unknown);

    document.getElementById('modStats').innerHTML = `
        <div class="stat-card"><div class="stat-value" style="color:var(--error);">${stats.KnownCheat || 0}</div><div class="stat-label">Known cheats</div></div>
        <div class="stat-card"><div class="stat-value" style="color:var(--warning);">${stats.Renamed || 0}</div><div class="stat-label">Renamed</div></div>
        <div class="stat-card"><div class="stat-value" style="color:var(--accent);">${stats.Unknown || 0}</div><div class="stat-label">Unknown</div></div>
        <div class="stat-card"><div class="stat-value" style="color:var(--success);">${data.TotalMods || 0}</div><div class="stat-label">Total mods</div></div>`;

    const groups = [
        { items: cheats, label: 'KnownCheat', badge: 'badge-error' },
        { items: renamed, label: 'Renamed', badge: 'badge-warning' },
        { items: xaero, label: 'Xaero >= 25.3', badge: 'badge-warning' },
        { items: unknown, label: 'Unknown', badge: 'badge-info' },
    ];

    const dirs = asArray(data.ScannedDirs);
    let html = `<div style="font:var(--font-caption);color:var(--text-muted);margin-bottom:4px;">${data.TotalMods || 0} mods in ${dirs.length} folders · ${data.TotalArchives || 0} archives checked</div>`;
    if (dirs.length) {
        html += `<details style="margin-bottom:12px;"><summary style="font:var(--font-caption);color:var(--text-muted);cursor:pointer;">scanned folders</summary>`
            + `<div style="font:var(--font-caption);color:var(--text-muted);padding:6px 0 0 12px;">${dirs.map(d => escHtml(d)).join('<br>')}</div></details>`;
    }

    html += '<div style="display:flex;gap:6px;margin-bottom:8px;">';
    html += '<button class="btn btn-sm btn-secondary" onclick="copyCheatNames()">copy names</button>';
    html += '</div>';

    if (!groups.some(g => g.items.length)) {
        html += '<div style="color:var(--success);padding:20px;">no cheats detected</div>';
        document.getElementById('modResults').innerHTML = html;
        toast('mod scan complete — clean', 'success');
        return;
    }

    html += '<div class="item-list">';
    groups.forEach(g => g.items.forEach(m => {
        const fname = m.FileName || m.Name || 'unknown';
        html += `<div class="item-row">
            <div class="item-row-main">
                <div class="item-row-name">${escHtml(fname)} <span class="btn-copy" onclick="copyText('${escHtml(fname).replace(/'/g, "\\'")}')"></span></div>
                <div class="item-row-meta">${escHtml(m.Path || '')}</div>
                ${m.Reason ? `<div class="item-row-meta" style="color:var(--warning);">${escHtml(m.Reason)}</div>` : ''}
            </div>
            <span class="badge ${g.badge}">${g.label}</span>
        </div>`;
    }));
    html += '</div>';
    document.getElementById('modResults').innerHTML = html;
    toast(`mod scan complete — ${cheats.length} cheats`, cheats.length ? 'error' : 'success');
}

async function runModScan() {
    if (scanLoading.mods) return;
    scanLoading.mods = true;
    _currentScanView = currentView;
    showProgress(5, 'scanning mods...');
    
    toast('scanning mods...', 'info');
    document.getElementById('modResults').innerHTML = '<div style="color:var(--text-muted);padding:12px;text-align:center;">scanning .jar mods — this may take a minute...</div>';
    try {
        const data = await bridge('checkmods', { fullScan: false });
        scanResults.mods = data;
        if (currentView === 'mods') renderModsResults(data);
        toast('mod scan complete', 'success');
    } catch (e) {
        toast('mod scan failed: ' + (e.message || String(e)), 'error');
        document.getElementById('modResults').innerHTML = `<div style="color:var(--error);padding:16px;">scan failed: ${e.message || String(e)}</div>`;
    } finally {
        scanLoading.mods = false;
        _currentScanView = null;
        hideProgress();
    }
}

async function renderBam() {
    const main = document.getElementById('mainContent');
    main.innerHTML = `
        <div class="main-header view-enter">
            <div><h1 class="main-title">BAM Parser</h1><p class="main-subtitle">Background Activity Moderator — registry entries</p></div>
            <button class="btn btn-primary" onclick="runBam()">parse BAM</button>
        </div>
        <div class="card view-enter" style="flex:1;overflow-y:auto;">
            <div class="card-header"><span class="card-title">Entries</span></div>
            <div id="bamResults"><div style="color:var(--text-muted);padding:20px;text-align:center;">click "parse BAM" to start</div></div>
        </div>`;
}

function renderBamResults(data) {
    if (!document.getElementById('bamResults')) return;
    if (data.error) {
        document.getElementById('bamResults').innerHTML = `<div style="color:var(--warning);padding:16px;">${data.error}</div>`;
        return;
    }
    const entries = data.entries || [];
    if (entries.length === 0) {
        document.getElementById('bamResults').innerHTML = '<div style="color:var(--text-muted);padding:16px;">no entries found</div>';
        return;
    }
    let html = `<div style="font:var(--font-caption);color:var(--text-muted);margin-bottom:8px;">${entries.length} entries</div>`;
    html += '<div class="table-wrap"><table><thead><tr><th>Path</th><th>Timestamp</th><th>SID</th></tr></thead><tbody>';
    entries.forEach(e => {
        html += `<tr><td class="truncate" style="max-width:400px;">${e.path || ''}</td><td>${e.timestamp || ''}</td><td style="font-size:11px;">${e.sid || ''}</td></tr>`;
    });
    html += '</tbody></table></div>';
    document.getElementById('bamResults').innerHTML = html;
    toast(`BAM: ${entries.length} entries`, 'success');
}

async function runBam() {
    if (scanLoading.bam) return;
    scanLoading.bam = true;
    _currentScanView = currentView;
    showProgress(5, 'parsing BAM registry...');
    
    toast('parsing BAM registry...', 'info');
    document.getElementById('bamResults').innerHTML = '<div class="progress"><div class="progress-fill indeterminate"></div></div><div style="color:var(--text-muted);padding:12px;text-align:center;">parsing registry...</div>';
    try {
        const data = await bridge('bam');
        scanResults.bam = data;
        if (currentView === 'bam') renderBamResults(data);
        toast('BAM parse complete', 'success');
    } catch (e) {
        toast('BAM parse failed: ' + (e.message || String(e)), 'error');
        document.getElementById('bamResults').innerHTML = `<div style="color:var(--error);padding:16px;">parse failed: ${e.message || String(e)}</div>`;
    } finally {
        scanLoading.bam = false;
        _currentScanView = null;
        hideProgress();
    }
}

async function renderFileCheck() {
    const main = document.getElementById('mainContent');
    main.innerHTML = `
        <div class="main-header view-enter">
            <div><h1 class="main-title">FileCheck</h1><p class="main-subtitle">Verify file extensions vs magic bytes</p></div>
            <button class="btn btn-primary" onclick="runFileCheckView()">scan files</button>
        </div>
        <div class="card view-enter" style="flex:1;overflow-y:auto;">
            <div class="card-header"><span class="card-title">Suspicious Files</span></div>
            <div id="fcResults"><div style="color:var(--text-muted);padding:20px;text-align:center;">click "scan files" to start</div></div>
        </div>`;
}

function renderFileCheckResults(data) {
    if (!document.getElementById('fcResults')) return;
    const sus = data.suspicious || [];
    if (sus.length === 0) {
        document.getElementById('fcResults').innerHTML = `<div style="color:var(--success);padding:16px;">all files match their extensions (${data.total_scanned} checked)</div>`;
        toast('filecheck complete: clean', 'success');
        return;
    }
    let html = `<div style="font:var(--font-caption);color:var(--text-muted);margin-bottom:8px;">${data.total_suspicious} suspicious out of ${data.total_scanned} scanned</div>`;
    html += '<div class="table-wrap"><table><thead><tr><th>File</th><th>Extension</th><th>Actual</th><th>Size</th></tr></thead><tbody>';
    sus.forEach(f => {
        html += `<tr><td class="truncate" style="max-width:350px;">${escHtml(f.path)}</td><td><span class="badge badge-warning">${escHtml(f.extension)}</span></td><td><span class="badge badge-error">${escHtml(f.real_type)}</span></td><td>${(f.size / 1024).toFixed(0)} KB <span class="btn-copy" onclick="copyText('${(f.size/1024).toFixed(0)} KB')"></span></td></tr>`;
    });
    html += '</tbody></table></div>';
    document.getElementById('fcResults').innerHTML = html;
    toast(`filecheck: ${data.total_suspicious} suspicious`, 'warning');
}

async function runFileCheckView() {
    if (scanLoading.filecheck) return;
    scanLoading.filecheck = true;
    _currentScanView = currentView;
    showProgress(5, 'scanning files...');
    
    toast('scanning files...', 'info');
    document.getElementById('fcResults').innerHTML = '<div class="progress"><div class="progress-fill indeterminate"></div></div><div style="color:var(--text-muted);padding:12px;text-align:center;">checking file magic bytes...</div>';
    try {
        const data = await bridge('filecheck');
        scanResults.filecheck = data;
        if (currentView === 'registry') renderFileCheckResults(data);
        toast('filecheck complete', 'success');
    } catch (e) {
        toast('filecheck failed: ' + (e.message || String(e)), 'error');
        document.getElementById('fcResults').innerHTML = `<div style="color:var(--error);padding:16px;">scan failed: ${e.message || String(e)}</div>`;
    } finally {
        scanLoading.filecheck = false;
        _currentScanView = null;
        hideProgress();
    }
}

document.addEventListener('DOMContentLoaded', () => {
    renderDashboard();
});
