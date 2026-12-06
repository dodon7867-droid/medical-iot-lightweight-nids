#!/usr/bin/env python3
"""Render a camera-only route and a bounded lab-client firewall for a fresh lab clone."""
import argparse
import ipaddress
from pathlib import Path


def camera_address(value):
    address = ipaddress.IPv4Address(value)
    private = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
    occupied = ('10.0.2.0/24', '10.0.60.0/24', '10.0.10.0/24',
                '10.0.20.0/24', '10.0.30.0/24', '10.0.40.0/24')
    if not any(address in ipaddress.ip_network(n) for n in private):
        raise ValueError('카메라는 실험망의 RFC1918 IPv4 주소여야 합니다.')
    if any(address in ipaddress.ip_network(n) for n in occupied):
        raise ValueError('카메라 주소가 VM 내부 구역과 중복됩니다.')
    return str(address)


def render(value, output):
    camera = camera_address(value)
    base = Path(__file__).resolve().parents[1] / 'openwrt/config/network'
    network = base.read_text() + f'''
config interface 'physcam'
    option device 'eth6'
    option proto 'static'
    option ipaddr '10.0.60.15'
    option netmask '255.255.255.0'
    option delegate '0'

config route 'physical_camera'
    option interface 'physcam'
    option target '{camera}/32'
    option gateway '10.0.60.2'
'''
    firewall = '''config defaults
    option input 'REJECT'
    option output 'ACCEPT'
    option forward 'REJECT'
    option synflood_protect '1'
    option flow_offloading '0'
    option flow_offloading_hw '0'

config zone
    option name 'inside'
    list network 'admin'
    list network 'cctv'
    list network 'clinic'
    list network 'monitor'
    option input 'ACCEPT'
    option output 'ACCEPT'
    option forward 'ACCEPT'

config zone
    option name 'wan'
    list network 'wan'
    option input 'REJECT'
    option output 'ACCEPT'
    option forward 'REJECT'

config zone
    option name 'mgmt'
    list network 'mgmt'
    option input 'REJECT'
    option output 'ACCEPT'
    option forward 'REJECT'

config zone
    option name 'camera'
    list network 'physcam'
    option input 'REJECT'
    option output 'REJECT'
    option forward 'REJECT'
    option masq '1'
'''
    firewall += f"    list masq_dest '{camera}/32'\n"
    firewall += '''
config rule
    option name 'mgmt-web-ssh'
    option src 'mgmt'
    option proto 'tcp'
    option dest_port '22 80'
    option target 'ACCEPT'
'''
    for name, zone, source in [('admin-rtsp', 'inside', '10.0.40.10'),
                               ('remote-rtsp', 'wan', '203.0.113.50'),
                               ('attacker-rtsp', 'wan', '203.0.113.7'),
                               ('router-rtsp-check', None, None)]:
        firewall += f"\nconfig rule\n    option name '{name}'\n"
        if zone:
            firewall += f"    option src '{zone}'\n    option src_ip '{source}'\n"
        firewall += f'''    option dest 'camera'
    option dest_ip '{camera}'
    option proto 'tcp'
    option dest_port '554'
    option family 'ipv4'
    option target 'ACCEPT'
'''
    output.mkdir(parents=True, exist_ok=True)
    (output / 'network').write_text(network)
    (output / 'firewall').write_text(firewall)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--camera-ip', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        render(args.camera_ip, args.output)
    except (ValueError, ipaddress.AddressValueError) as error:
        parser.error(str(error))
