import { tsubasaProxyToUri } from '../../../../functions/utils/tsubasa.js';

/**
 * 将 Clash tsubasa-tun 代理配置转换为官方 tsubasa:// URL
 */
export function convertTsubasaToUrl(proxy) {
    return tsubasaProxyToUri(proxy);
}
