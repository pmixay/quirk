// Copyright (C) 2016 The Qt Company Ltd.
// Copyright (C) 2016 Klarälvdalens Datakonsult AB, a KDAB Group company, info@kdab.com, author Milian Wolff <milian.wolff@kdab.com>
// SPDX-License-Identifier: LicenseRef-Qt-Commercial OR LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only
// Qt-Security score:critical reason:data-parser

"use strict";

var QWebChannelMessageTypes = {
    signal: 1,
    propertyUpdate: 2,
    init: 3,
    idle: 4,
    debug: 5,
    invokeMethod: 6,
    connectToSignal: 7,
    disconnectFromSignal: 8,
    setProperty: 9,
    response: 10,
};

var QWebChannel = function(transport, initCallback)
{
    if (typeof transport !== "object" || typeof transport.send !== "function") {
        console.error("The QWebChannel expects a transport object with a send function and onmessage callback property." +
                      " The given object is invalid: " + typeof transport);
        return;
    }

    var channel = this;
    this.transport = transport;

    this.send = function(data)
    {
        if (typeof data === "string") {
            this.transport.send(data);
        } else {
            var s = JSON.stringify(data);
            if (data.type === QWebChannelMessageTypes.invokeMethod) {
                console.log('QW_SEND invokeMethod method=' + data.method + ' args=' + JSON.stringify(data.arguments));
            }
            this.transport.send(s);
        }
    };

    this.execCallbacks = {};
    this.execId = 0;
    this.objects = {};

    this.registerObject = function(name, object) {
        channel.objects[name] = object;
    };

    this.handleSignal = function(message)
    {
        var object = this.objects[message.object];
        if (object) {
            object.signalEmitted(message.signal, message.args);
        } else {
            console.warn("Unhandled signal: " + message.object + "::" + message.signal);
        }
    };

    this.handleResponse = function(message)
    {
        if (!message.hasOwnProperty("id")) {
            console.error("Invalid response message:", message);
            return;
        }
        var callback = this.execCallbacks[message.id];
        if (callback !== undefined) {
            delete this.execCallbacks[message.id];
            callback(message.data);
        } else {
            console.error("Received response with unknown ID:", message.id);
        }
    };

    this.handlePropertyUpdate = function(message)
    {
        for (var i in message.data) {
            var data = message.data[i];
            var object = this.objects[data.object];
            if (object) {
                object.propertyUpdate(data.signals, data.properties);
            } else {
                console.warn("Unhandled property update: " + data.object + "::" + data.signals);
            }
        }
    };

    this.transport.onmessage = function(message)
    {
        var data = message.data;
        if (typeof data === "string") {
            data = JSON.parse(data);
        }
        console.log('QW_RECV type=' + data.type + ' id=' + data.id);
        switch (data.type) {
            case QWebChannelMessageTypes.signal:
                channel.handleSignal(data);
                break;
            case QWebChannelMessageTypes.response:
                channel.handleResponse(data);
                break;
            case QWebChannelMessageTypes.propertyUpdate:
                channel.handlePropertyUpdate(data);
                break;
            default:
                console.error("unimplemented channel message type:", data.type);
                break;
        }
    };

    this.exec = function(data, callback)
    {
        if (!data.id) {
            data.id = this.execId++;
        }
        if (callback) {
            this.execCallbacks[data.id] = callback;
        }
        this.send(data);
    };

    this.init = function(callback)
    {
        var initArguments = {type: QWebChannelMessageTypes.init};
        if (callback) {
            channel.exec(initArguments, function(data) {
                for (var objectName in data) {
                    if (!data[objectName].objectName) {
                        data[objectName].objectName = objectName;
                    }
                    new QObject(data[objectName], channel);
                }
                if (callback) {
                    callback(channel);
                }
            });
        } else {
            channel.exec(initArguments);
        }
    };

    this.init(initCallback);
}

function QObject(data, parent)
{
    this.__id__ = data.id || data.objectName;
    this.__objectName = data.objectName;
    this.__properties = {};
    this.__signals = {};
    this.__signalProxies = {};
    this.__propertyUpdates = {};
    this.__parent = parent;
    this.__destroyed = false;

    var object = this;

    this.destroy = function() {
        object.__destroyed = true;
    };

    this.signalEmitted = function(signalName, signalArgs)
    {
        var proxies = object.__signalProxies[signalName];
        if (proxies !== undefined) {
            for (var i = 0; i < proxies.length; ++i) {
                proxies[i].apply(null, signalArgs);
            }
        }
    };

    this.propertyUpdate = function(signals, propertyMap)
    {
        for (var propertyName in propertyMap) {
            var value = propertyMap[propertyName];
            object.__properties[propertyName] = value;
        }
        for (var signalName in signals) {
            object.signalEmitted(signalName, signals[signalName]);
        }
    };

    this.propertyUpdate(data.signals, data.properties);

    if (data.methods) {
        for (var i = 0; i < data.methods.length; ++i) {
            (function(methodData, methodIdx) {
                var methodName = Array.isArray(methodData) ? methodData[0] : methodData.name;
                var methodIndex = Array.isArray(methodData) ? methodData[1] : (methodData.index !== undefined ? methodData.index : methodIdx);

                object[methodName] = function() {
                    var args = [];
                    var callback;
                    for (var a = 0; a < arguments.length; ++a) {
                        var arg = arguments[a];
                        if (typeof arg === "function") {
                            callback = arg;
                        } else if (arg instanceof QObject && object.__parent) {
                            args.push({
                                type: "QObject",
                                id: arg.__id__
                            });
                        } else {
                            args.push(arg);
                        }
                    }
                    var message = {
                        type: QWebChannelMessageTypes.invokeMethod,
                        object: object.__id__,
                        method: methodIndex,
                        arguments: args
                    };
                    object.__parent.exec(message, function(response) {
                        if (response !== undefined) {
                            var result;
                            if (typeof response === "string") {
                                result = response;
                            } else if (typeof response === "object" && response !== null) {
                                if (response.data !== undefined) {
                                    result = response.data;
                                } else {
                                    result = response;
                                }
                            } else {
                                result = response;
                            }
                            if (callback) {
                                callback(result);
                            }
                        }
                    });
                };
            })(data.methods[i], i);
        }
    }

    if (data.signals) {
        for (var i = 0; i < data.signals.length; ++i) {
            (function(signalData) {
                var signalName = Array.isArray(signalData) ? signalData[0] : signalData.name;
                var signalIndex = Array.isArray(signalData) ? signalData[1] : (signalData.index !== undefined ? signalData.index : i);
                object[signalName] = {
                    connect: function(callback) {
                        if (typeof callback !== "function") {
                            console.error("Bad callback given to connect to signal " + signalName);
                            return;
                        }
                        var proxies = object.__signalProxies[signalName];
                        if (proxies === undefined) {
                            proxies = [];
                            object.__signalProxies[signalName] = proxies;
                            var message = {
                                type: QWebChannelMessageTypes.connectToSignal,
                                object: object.__id__,
                                signal: signalIndex
                            };
                            object.__parent.exec(message);
                        }
                        proxies.push(callback);
                    },
                    disconnect: function(callback) {
                        var proxies = object.__signalProxies[signalName];
                        if (proxies !== undefined) {
                            for (var i = 0; i < proxies.length; ++i) {
                                if (proxies[i] === callback) {
                                    proxies.splice(i, 1);
                                    if (proxies.length === 0) {
                                        var message = {
                                            type: QWebChannelMessageTypes.disconnectFromSignal,
                                            object: object.__id__,
                                            signal: signalIndex
                                        };
                                        object.__parent.exec(message);
                                    }
                                    return;
                                }
                            }
                            console.error("Cannot disconnect: unknown callback for signal " + signalName);
                        }
                    },
                    emit: function() {
                        var signalArgs = [];
                        for (var i = 0; i < arguments.length; ++i) {
                            signalArgs.push(arguments[i]);
                        }
                        object.signalEmitted(signalName, signalArgs);
                    }
                };
            })(data.signals[i]);
        }
    }

    if (data.properties) {
        if (Array.isArray(data.properties)) {
            for (var i = 0; i < data.properties.length; ++i) {
                (function(propData) {
                    var propIndex = Array.isArray(propData) ? propData[0] : propData.index;
                    var propName = Array.isArray(propData) ? propData[1] : propData.name;
                    var propDefault = Array.isArray(propData) ? propData[3] : propData.value;
                    object.__properties[propName] = propDefault;
                    Object.defineProperty(object, propName, {
                        get: function() {
                            return object.__properties[propName];
                        },
                        set: function(value) {
                            if (value === object.__properties[propName]) {
                                return;
                            }
                            var message = {
                                type: QWebChannelMessageTypes.setProperty,
                                object: object.__id__,
                                property: propIndex,
                                value: value
                            };
                            object.__parent.exec(message);
                        },
                        enumerable: true,
                        configurable: false
                    });
                })(data.properties[i]);
            }
        } else {
            for (var propertyName in data.properties) {
                (function(propData) {
                    object.__properties[propertyName] = propData.value;
                    Object.defineProperty(object, propertyName, {
                        get: function() {
                            return object.__properties[propertyName];
                        },
                        set: function(value) {
                            if (value === object.__properties[propertyName]) {
                                return;
                            }
                            var message = {
                                type: QWebChannelMessageTypes.setProperty,
                                object: object.__id__,
                                property: propData.index,
                                value: value
                            };
                            object.__parent.exec(message);
                        },
                        enumerable: true,
                        configurable: false
                    });
                })(data.properties[propertyName]);
            }
        }
    }

    if (parent.registerObject) {
        parent.registerObject(data.objectName, this);
    }
}

QObject.prototype.connect = function(signalName, callback)
{
    if (typeof this[signalName] !== "undefined") {
        this[signalName].connect(callback);
    }
};

QObject.prototype.disconnect = function(signalName, callback)
{
    if (typeof this[signalName] !== "undefined") {
        this[signalName].disconnect(callback);
    }
};
