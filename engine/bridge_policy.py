"""Classify the exact address sent to the upstream SOCKS endpoint, without local DNS."""
import ipaddress
import re

import clash_override as rules


PROTECTED = (rules.OFFICIAL_SUFFIX_DOMAINS + rules.PAYMENT_KYC_SUPPORT_DOMAINS
             + rules.CAPTCHA_DOMAINS)
NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in rules.ANTHROPIC_IP_CIDRS)
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
NUMBER = re.compile(r'(?:[0-9]+|0x[0-9a-f]+)')


def canonical_host(host):
    if not host or '%' in host or any(ord(ch) < 33 or ord(ch) == 127 for ch in host):
        raise ValueError('无效的代理目标')
    if ':' in host:
        addr = ipaddress.IPv6Address(host)
        return str(addr.ipv4_mapped or addr)
    return host.encode('idna').decode('ascii').lower().removesuffix('.')


def _matches(host, domains):
    return any(host == domain or host.endswith('.' + domain) for domain in domains)


def requires_chain(host, allow_third_party):
    """Reject prohibited destinations. Return whether the bound route must be verified."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split('.')
        if (len(host) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(s) for s in labels)
                or NUMBER.fullmatch(labels[-1]) or _matches(host, ('localhost', 'local', 'home.arpa'))):
            raise ValueError('拒绝本地地址或无效域名')
        if _matches(host, rules.TELEMETRY_REJECT_DOMAINS):
            raise ValueError('代理策略拒绝此域名')
        protected = host in rules.OFFICIAL_EXACT_DOMAINS or _matches(host, PROTECTED)
    else:
        if (not addr.is_global or addr.is_multicast or addr.is_reserved or addr.is_loopback
                or addr.is_link_local or addr.is_unspecified or getattr(addr, 'is_site_local', False)):
            raise ValueError('拒绝非公网 IP')
        protected = any(addr in net for net in NETWORKS)
    if not protected and allow_third_party is not True:
        raise ValueError('仅允许受保护的服务')
    return protected
