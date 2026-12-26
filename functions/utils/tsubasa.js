/**
 * Tsubasa 协议节点工具（前后端共用，纯 Web API 无平台依赖）
 *
 * 官方分享链接格式（与 AFK-in-RL/tsubasa subscribe.ParseURI 一致）：
 *   tsubasa://PASSWORD@host:port?obfs=tls&transport=udp&look=quic&sni=...#Name
 *
 * Clash / mihomo 侧输出为 Bettbox（bejiba 补丁核心）识别的 type: tsubasa-tun。
 */

export function isTsubasaClashProxy(proxy) {
    const type = String(proxy?.type || '').toLowerCase();
    return type === 'tsubasa-tun' || type === 'tsubasa';
}

function safeDecode(value) {
    try {
        return decodeURIComponent(value);
    } catch {
        return value;
    }
}

// 不可信输入可能含孤立代理项（如来自 YAML 的 \uD800），encodeURIComponent 会抛 URIError
function toWellFormed(value) {
    const s = String(value ?? '');
    if (typeof s.toWellFormed === 'function') return s.toWellFormed();
    return s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '');
}

function safeEncode(value) {
    return encodeURIComponent(toWellFormed(value));
}

function isValidIpv6(value) {
    if (!/^[0-9a-fA-F:.]+$/.test(value) || !value.includes(':')) return false;
    try {
        new URL(`http://[${value}]/`);
        return true;
    } catch {
        return false;
    }
}

function isValidHost(server) {
    if (!server) return false;
    if (/[\s/\\?#@\x00-\x1f\x7f]/.test(server)) return false;
    if (server.includes(':')) return isValidIpv6(server);
    return /^[A-Za-z0-9._-]+$/.test(server);
}

/**
 * 解析官方 also 参数（逗号分隔的 IP 或 IP:PORT，IPv6 需方括号+端口）。
 * 返回 [{ host, port }] 或 null（格式非法）。
 */
function parseAlsoWays(also, defaultPort) {
    if (!also) return [];
    const entries = String(also)
        .split(',')
        .map((s) => s.trim());
    if (!entries.length || entries.some((e) => !e)) return null;
    const ways = [];
    for (const entry of entries) {
        let m;
        let host = '';
        let port = defaultPort;
        if ((m = entry.match(/^\[([^\]]+)\]:(\d+)$/))) {
            host = m[1];
            port = Number(m[2]);
            if (!isValidIpv6(host)) return null;
        } else if ((m = entry.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/))) {
            host = m[1];
            port = Number(m[2]);
            if (host.split('.').some((o) => Number(o) > 255)) return null;
        } else if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(entry)) {
            if (entry.split('.').some((o) => Number(o) > 255)) return null;
            host = entry;
        } else if (isValidIpv6(entry)) {
            host = entry;
        } else {
            return null;
        }
        if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
        ways.push({ host, port });
    }
    return ways;
}

/**
 * 解析官方 tsubasa:// URI；非法或缺少必要字段返回 null。
 */
export function parseTsubasaUri(input) {
    if (typeof input !== 'string') return null;
    const text = input.trim();
    const m = /^tsubasa:\/\//i.exec(text);
    if (!m) return null;

    const body = text.slice(m[0].length);
    const hashIdx = body.indexOf('#');
    const fragRaw = hashIdx >= 0 ? body.slice(hashIdx + 1) : '';
    const withoutFrag = hashIdx >= 0 ? body.slice(0, hashIdx) : body;
    const qIdx = withoutFrag.indexOf('?');
    const authority = qIdx >= 0 ? withoutFrag.slice(0, qIdx) : withoutFrag;
    const queryStr = qIdx >= 0 ? withoutFrag.slice(qIdx + 1) : '';

    const atIdx = authority.lastIndexOf('@');
    const userInfoRaw = atIdx >= 0 ? authority.slice(0, atIdx) : '';
    const hostPortRaw = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
    if (/[\s/\\?#@]/.test(hostPortRaw)) return null;

    // 官方 ParseURI 允许空密码（u.User 为 nil），但客户端实际要求 PSK；无密码节点无意义，直接丢弃
    const password = userInfoRaw ? safeDecode(userInfoRaw) : '';
    let server = '';
    let port = 0;
    let hostMatch = hostPortRaw.match(/^\[([^\]]+)\]:(\d+)$/);
    if (hostMatch) {
        server = hostMatch[1];
        port = Number(hostMatch[2]);
    } else {
        hostMatch = hostPortRaw.match(/^([^:[\]]+):(\d+)$/);
        if (hostMatch) {
            server = hostMatch[1];
            port = Number(hostMatch[2]);
        }
    }
    if (!server || !Number.isInteger(port) || port < 1 || port > 65535 || !password) {
        return null;
    }
    if (!isValidHost(server)) return null;

    const q = new URLSearchParams(queryStr);
    let transport = String(q.get('transport') || 'udp').toLowerCase();
    let look = String(q.get('look') || '').toLowerCase();
    // 官方规范写 faketcp-auto；兼容常见别名 auto/tcp
    if (transport === 'auto') transport = 'faketcp-auto';
    if (transport === 'tcp') {
        transport = 'udp';
        if (look === 'tls') look = 'quic';
    }
    if (!['udp', 'faketcp', 'faketcp-auto'].includes(transport)) return null;

    const obfsParam = String(q.get('obfs') || '').toLowerCase();
    if (!['', 'none', 'tls'].includes(obfsParam)) return null;
    const obfs = obfsParam !== '' && obfsParam !== 'none';
    const obfsPrefix = obfs ? obfsParam || 'tls' : 'none';

    const sni = q.get('sni') || '';
    if (!['', 'quic', 'tls'].includes(look)) return null;
    if (look) {
        const allowedTransports = look === 'quic' ? ['udp', 'faketcp-auto'] : ['faketcp'];
        if (!sni || !allowedTransports.includes(transport) || obfs) return null;
    }

    const via = q.get('via') || '';
    const ip = q.get('ip') || '';
    const also = q.get('also') || '';
    if (also) {
        if (!parseAlsoWays(also, port)) return null;
        if (!['udp', 'faketcp-auto'].includes(transport) || via) return null;
    }

    const name = fragRaw
        ? safeDecode(fragRaw)
        : `${server.includes(':') ? `[${server}]` : server}:${port}`;

    return {
        name,
        server,
        port,
        password,
        transport,
        obfs,
        obfsPrefix,
        look,
        sni: look ? sni : '',
        via,
        ip,
        also,
    };
}

/**
 * 将规范化字段序列化为官方 tsubasa:// URI（与 Go Node.URI 参数对齐）。
 */
export function buildTsubasaUri(desc) {
    if (!desc || !desc.server || !desc.port || !desc.password) return null;
    if (!isValidHost(String(desc.server))) return null;
    if (desc.look && !desc.sni) return null;
    const host = String(desc.server).includes(':') ? `[${desc.server}]` : String(desc.server);
    let uri = `tsubasa://${safeEncode(desc.password)}@${host}:${desc.port}`;
    const q = new URLSearchParams();
    if (desc.transport && desc.transport !== 'udp') {
        q.set('transport', desc.transport === 'auto' ? 'faketcp-auto' : desc.transport);
    }
    if (desc.look) {
        q.set('look', desc.look);
    } else if (desc.obfs) {
        q.set('obfs', desc.obfsPrefix && desc.obfsPrefix !== 'none' ? desc.obfsPrefix : 'tls');
    }
    if (desc.sni) q.set('sni', desc.sni);
    if (desc.via) q.set('via', desc.via);
    if (desc.ip) q.set('ip', desc.ip);
    if (desc.also) q.set('also', desc.also);
    const qs = q.toString();
    if (qs) uri += `?${qs}`;
    if (desc.name) uri += `#${safeEncode(desc.name)}`;
    return uri;
}

/**
 * tsubasa:// URL -> Bettbox (type: tsubasa-tun) Clash 代理对象。
 * 带 via（中继链）的节点 Bettbox 不支持，返回 null 让调用方跳过而不是输出错误节点。
 */
export function tsubasaUriToClashProxy(uri) {
    const desc = typeof uri === 'string' ? parseTsubasaUri(uri) : uri;
    if (!desc) return null;
    if (desc.via) return null;

    const transport =
        desc.transport === 'faketcp'
            ? 'faketcp'
            : desc.transport === 'faketcp-auto'
              ? 'auto'
              : 'udp';

    const proxy = {
        name: desc.name,
        type: 'tsubasa-tun',
        server: desc.server,
        port: desc.port,
        password: desc.password,
        udp: true,
        transport,
        streams: true,
        obfs: desc.look ? false : Boolean(desc.obfs),
        // 官方安装脚本与 Betbox README 默认开启 FEC；服务端 exit.toml 默认 fec = true
        fec: true,
        mtu: 1380,
        'max-wire': 1452,
        window: 'auto',
        policy: 'auto',
    };

    if (!desc.look && desc.obfs) {
        proxy['obfs-prefix'] = desc.obfsPrefix || 'tls';
    }
    if (desc.look) {
        proxy.look = desc.look;
        proxy['look-name'] = desc.sni;
        if (desc.look === 'tls') proxy.transport = 'faketcp';
    }
    if (desc.also) {
        const ways = parseAlsoWays(desc.also, desc.port);
        if (!ways) return null;
        const fmt = (h, p) => `${h.includes(':') ? `[${h}]` : h}:${p}`;
        proxy.servers = [fmt(desc.server, desc.port), ...ways.map((w) => fmt(w.host, w.port))];
    }
    return proxy;
}

/**
 * Clash type: tsubasa-tun（或 Clash Party 的 tsubasa）代理对象 -> 官方 tsubasa:// URI。
 */
export function tsubasaProxyToUri(proxy) {
    if (!proxy || !proxy.server || !proxy.port || !proxy.password) return null;
    const port = Number(proxy.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    const server = String(proxy.server).replace(/^\[|\]$/g, '');
    if (!isValidHost(server)) return null;

    let transport = String(proxy.transport || 'udp').toLowerCase();
    if (transport === 'auto') transport = 'faketcp-auto';
    if (!['udp', 'faketcp', 'faketcp-auto'].includes(transport)) transport = 'udp';

    const look = String(proxy.look || '').toLowerCase();
    const sni = proxy['look-name'] || proxy.sni || proxy.servername || '';
    // 官方规范 look 必须带 sni，否则生成非法 URI，宁可丢弃该节点
    if (look && !sni) return null;
    let obfs = proxy.obfs === true || proxy.obfs === 'true';
    let obfsPrefix = String(proxy['obfs-prefix'] || 'none').toLowerCase();
    if (!['none', 'tls'].includes(obfsPrefix)) obfsPrefix = 'none';
    if (look) obfs = false;

    const ipVal = String(proxy.ip || '');
    // Streams 模式下不输出内网 IP，避免把固定 L3 地址带给所有客户端
    const ip = !proxy.streams && ipVal && ipVal !== 'auto' ? ipVal : '';

    return buildTsubasaUri({
        name: proxy.name || '',
        server,
        port,
        password: String(proxy.password),
        transport,
        obfs: look ? false : obfs,
        obfsPrefix: obfsPrefix === 'none' ? 'tls' : obfsPrefix,
        look,
        sni,
        via: '',
        ip,
        also: '',
    });
}
