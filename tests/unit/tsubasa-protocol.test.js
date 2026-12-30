import { describe, it, expect } from 'vitest';
import yaml from 'js-yaml';
import { urlToClashProxy } from '../../functions/utils/url-to-clash.js';
import { convertClashProxyToUrl as backendClashToUrl } from '../../functions/utils/clash-to-url.js';
import {
    parseTsubasaUri,
    buildTsubasaUri,
    tsubasaProxyToUri,
} from '../../functions/utils/tsubasa.js';
import { extractValidNodes, parseNodeList } from '../../functions/modules/utils/node-parser.js';
import { isRealProxyNode } from '../../functions/services/subscription-service.js';
import { isManualNode, detectNodeProtocol } from '../../functions/modules/external-api-mappers.js';
import {
    generateBuiltinClashConfig,
    generateProxiesOnly,
} from '../../functions/modules/subscription/builtin-clash-generator.js';
import { generateBuiltinSingboxConfig } from '../../functions/modules/subscription/builtin-singbox-generator.js';
import { generateBuiltinSurgeConfig } from '../../functions/modules/subscription/builtin-surge-generator.js';
import {
    determineTargetFormat,
    isMetaCore,
} from '../../functions/modules/subscription/user-agent-utils.js';
import { convertClashProxyToUrl as frontendClashToUrl } from '../../src/utils/protocols/clash.js';
import { validateGeneratedUrl } from '../../src/utils/protocols/validator.js';

const BASIC = 'tsubasa://pass123@sg.example.com:8107?obfs=tls#SG%20V4';
const BETBOX_UA = 'Bettbox/1.20.6';

describe('tsubasa 协议支持', () => {
    it('将官方 tsubasa:// URI 转为 Bettbox type: tsubasa-tun', () => {
        const p = urlToClashProxy(BASIC);
        expect(p).toBeTruthy();
        expect(p).toMatchObject({
            name: 'SG V4',
            type: 'tsubasa-tun',
            server: 'sg.example.com',
            port: 8107,
            password: 'pass123',
            udp: true,
            transport: 'udp',
            streams: true,
            obfs: true,
            'obfs-prefix': 'tls',
            fec: true,
        });
        expect(p.ip).toBeUndefined();
        // 默认 Clash 输出（无 Bettbox UA）不包含 tsubasa-tun，显式允许时才输出
        expect(generateProxiesOnly(BASIC)).not.toContain('tsubasa-tun');
        expect(generateProxiesOnly(BASIC, { allowTsubasa: true })).toContain('tsubasa-tun');
    });

    it('支持 IPv6、transport 映射及 look 参数规则', () => {
        const p6 = urlToClashProxy('tsubasa://pw@[2001:db8::1]:9000?transport=faketcp#v6node');
        expect(p6.server).toBe('2001:db8::1');
        expect(p6.port).toBe(9000);
        expect(p6.transport).toBe('faketcp');

        const pa = urlToClashProxy('tsubasa://pw@example.com:1234?transport=faketcp-auto#auto');
        expect(pa.transport).toBe('auto');
        expect(
            urlToClashProxy('tsubasa://pw@example.com:1234?transport=auto#auto2').transport
        ).toBe('auto');

        const lk = urlToClashProxy(
            'tsubasa://pw@example.com:443?look=quic&sni=www.example.com#look'
        );
        expect(lk.look).toBe('quic');
        expect(lk['look-name']).toBe('www.example.com');
        expect(lk.obfs).toBe(false);

        // 官方规范：look 与 obfs 互斥；look 可不传 sni（由客户端自动选择站点）
        expect(
            urlToClashProxy('tsubasa://pw@h.com:443?look=quic&sni=a.com&obfs=tls#bad')
        ).toBeNull();
        const noSni = urlToClashProxy('tsubasa://pw@h.com:443?look=quic#nosni');
        expect(noSni).toBeTruthy();
        expect(noSni.look).toBe('quic');
        expect(noSni['look-name']).toBeUndefined();
        expect(urlToClashProxy('tsubasa://pw@h.com#noport')).toBeNull();
        // 非法主机名与 transport
        expect(urlToClashProxy('tsubasa://pw@bad host:443#x')).toBeNull();
        expect(urlToClashProxy('tsubasa://pw@host/x:443#x')).toBeNull();
        expect(urlToClashProxy('tsubasa://pw@h.com:443?transport=foo#x')).toBeNull();
    });

    it('Clash tsubasa-tun 与官方 tsubasa:// URI 可双向往返（含特殊字符密码与 look）', () => {
        for (const conv of [backendClashToUrl, frontendClashToUrl]) {
            const special = 'p@ss:w/中&x=1+2%3';
            const proxy = {
                name: '测试节点',
                type: 'tsubasa-tun',
                server: '10.0.0.1',
                port: 8123,
                password: special,
                obfs: true,
                'obfs-prefix': 'tls',
                transport: 'auto',
            };
            const uri = conv(proxy);
            expect(uri.startsWith('tsubasa://')).toBe(true);
            expect(validateGeneratedUrl(uri)).toBe(true);
            const back = urlToClashProxy(uri);
            expect(back.password).toBe(special);
            expect(back.server).toBe('10.0.0.1');
            expect(back.port).toBe(8123);
            expect(back.name).toBe('测试节点');
            expect(back.transport).toBe('auto');
            expect(back.obfs).toBe(true);
            expect(back['obfs-prefix']).toBe('tls');

            // 兼容 Clash Party 的 type: tsubasa 别名
            const aliasUri = conv({ ...proxy, type: 'tsubasa' });
            expect(parseTsubasaUri(aliasUri).password).toBe(special);

            // look 模式往返
            const lookProxy = {
                name: 'look-node',
                type: 'tsubasa-tun',
                server: 'look.example.com',
                port: 443,
                password: 'pw',
                look: 'quic',
                'look-name': 'www.example.com',
            };
            const lookUri = conv(lookProxy);
            expect(lookUri).toContain('look=quic');
            expect(lookUri).toContain('sni=www.example.com');
            const lookBack = urlToClashProxy(lookUri);
            expect(lookBack.look).toBe('quic');
            expect(lookBack['look-name']).toBe('www.example.com');
            expect(lookBack.obfs).toBe(false);
        }
    });

    it('look 缺 sni 时省略 sni/look-name（客户端自动选站）并可往返；孤立代理项密码不抛异常', () => {
        const noSniUri = tsubasaProxyToUri({
            name: 'autolook',
            type: 'tsubasa-tun',
            server: 'h.example.com',
            port: 443,
            password: 'pw',
            look: 'quic',
        });
        expect(noSniUri).toBeTruthy();
        expect(noSniUri).toContain('look=quic');
        expect(noSniUri).not.toContain('sni=');
        const noSniBack = urlToClashProxy(noSniUri);
        expect(noSniBack.look).toBe('quic');
        expect(noSniBack['look-name']).toBeUndefined();
        const builtNoSni = buildTsubasaUri({ server: 'h.example.com', port: 443, password: 'pw', look: 'quic' });
        expect(builtNoSni).not.toContain('sni=');

        const surrogatePw = 'pw\uD800x';
        expect(() =>
            tsubasaProxyToUri({
                name: 'surr',
                type: 'tsubasa-tun',
                server: 'h.example.com',
                port: 443,
                password: surrogatePw,
            })
        ).not.toThrow();
        const uri = tsubasaProxyToUri({
            name: 'surr',
            type: 'tsubasa-tun',
            server: 'h.example.com',
            port: 443,
            password: surrogatePw,
        });
        expect(typeof uri).toBe('string');
        expect(parseTsubasaUri(uri)).toBeTruthy();
    });

    it('官方 URI 序列化与解析对称，未命名时默认取 host:port', () => {
        const uri = buildTsubasaUri(
            parseTsubasaUri('tsubasa://my%40pw@example.com:15300?obfs=none#A')
        );
        expect(uri).toContain('my%40pw@example.com:15300');
        expect(uri.endsWith('#A')).toBe(true);
        const noName = parseTsubasaUri('tsubasa://secretpass@myhost:15300');
        expect(noName.name).toBe('myhost:15300');
        const parsedList = parseNodeList('tsubasa://secretpass@myhost:15300');
        expect(parsedList[0].protocol).toBe('tsubasa');
        expect(parsedList[0].name).toBe('myhost:15300');
        expect(parsedList[0].name).not.toContain('secretpass');
    });

    it('支持 base64 混合订阅与手动节点识别、真实节点过滤', () => {
        const raw = ['trojan://tpw@t.example.com:443#T1', BASIC].join('\n');
        const b64 = Buffer.from(raw, 'utf-8').toString('base64');
        const urls = extractValidNodes(b64);
        expect(urls).toContain(BASIC);
        const objs = parseNodeList(b64);
        expect(objs.some((n) => n.protocol === 'tsubasa' && n.name === 'SG V4')).toBe(true);
        expect(isRealProxyNode(BASIC)).toBe(true);
        expect(isManualNode({ url: BASIC })).toBe(true);
        expect(detectNodeProtocol(BASIC)).toBe('tsubasa');
    });

    it('内置 Clash 输出按客户端支持情况决定是否包含 tsubasa-tun', () => {
        const input = ['trojan://tpw@t.example.com:443#T1', BASIC].join('\n');

        // Bettbox UA：包含 tsubasa-tun 且进入策略组
        const bettboxYaml = generateBuiltinClashConfig(input, { userAgent: BETBOX_UA });
        const doc = yaml.load(bettboxYaml);
        const tnode = doc.proxies.find((p) => p.type === 'tsubasa-tun');
        expect(tnode).toBeTruthy();
        expect(tnode.name).toContain('SG V4');
        const groupNames = (doc['proxy-groups'] || []).flatMap((g) => g.proxies || []);
        expect(groupNames).toContain(tnode.name);

        // 标准 Clash 客户端：跳过 tsubasa，不破坏整份配置，普通节点仍保留
        for (const ua of ['clash-verge/2.0', 'mihomo/1.19.0', 'ClashMetaForAndroid/2.11']) {
            const standard = yaml.load(generateBuiltinClashConfig(input, { userAgent: ua }));
            expect(standard.proxies.some((p) => p.type === 'tsubasa-tun')).toBe(false);
            expect(standard.proxies.some((p) => p.type === 'trojan')).toBe(true);
        }

        // 显式 ?tsubasa=1 覆盖
        const forced = yaml.load(
            generateBuiltinClashConfig(input, {
                userAgent: 'clash-verge/2.0',
                searchParams: new URLSearchParams('tsubasa=1'),
            })
        );
        expect(forced.proxies.some((p) => p.type === 'tsubasa-tun')).toBe(true);

        // singbox / surge 自动安全跳过
        const sb = JSON.parse(generateBuiltinSingboxConfig(input, { userAgent: BETBOX_UA }));
        expect(sb.outbounds.some((o) => o.tag && String(o.tag).includes('SG V4'))).toBe(false);
        const surge = generateBuiltinSurgeConfig(input, { userAgent: BETBOX_UA });
        expect(surge).not.toContain('tsubasa-tun');
    });

    it('via 中继链节点在 Clash 输出中跳过，但原始 URI 保留给 base64 订阅', () => {
        const viaUri = 'tsubasa://endpw@relay.example.com:8107?via=relaypw#via-node';
        expect(urlToClashProxy(viaUri)).toBeNull();
        expect(extractValidNodes(viaUri)).toContain(viaUri);
        const doc = yaml.load(
            generateBuiltinClashConfig([viaUri, BASIC].join('\n'), { userAgent: BETBOX_UA })
        );
        expect(doc.proxies.some((p) => p.name.includes('via-node'))).toBe(false);
        expect(doc.proxies.some((p) => p.name.includes('SG V4'))).toBe(true);
    });

    it('also 多路径参数映射到 Bettbox servers 并校验格式', () => {
        const p = urlToClashProxy(
            'tsubasa://pw@sg.example.com:8107?also=1.2.3.4,5.6.7.8:9000,[2001:db8::2]:9100#multi'
        );
        expect(p.servers).toEqual([
            'sg.example.com:8107',
            '1.2.3.4:8107',
            '5.6.7.8:9000',
            '[2001:db8::2]:9100',
        ]);
        expect(urlToClashProxy('tsubasa://pw@h.example.com:8107?also=not-an-ip#bad')).toBeNull();
        expect(
            urlToClashProxy('tsubasa://pw@h.example.com:8107?transport=faketcp&also=1.2.3.4#bad2')
        ).toBeNull();
        expect(
            urlToClashProxy('tsubasa://pw@h.example.com:8107?via=relaypw&also=1.2.3.4#bad3')
        ).toBeNull();
    });

    it('Bettbox UA 自动识别为 Clash / Meta 输出', () => {
        expect(determineTargetFormat(BETBOX_UA, new URLSearchParams())).toBe('clash');
        expect(isMetaCore(BETBOX_UA)).toBe(true);
        expect(determineTargetFormat('tsb/1.0', new URLSearchParams({ target: 'base64' }))).toBe(
            'base64'
        );
    });
});
