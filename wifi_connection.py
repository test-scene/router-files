"""User-initiated Wi-Fi connections through the operating system.

No background connections, credentials caching or automatic password guessing.
"""
from __future__ import annotations

import os
import platform
import re
import subprocess
import tempfile
import time
import uuid
from xml.etree import ElementTree as ET

from wifi_scanner import AccessPoint, normalize_bssid, run_command, split_nmcli_line


class PasswordRequired(RuntimeError):
    """The operating system needs a passphrase for this Wi-Fi network."""


class UnsupportedAuthentication(RuntimeError):
    """Network authentication must be configured in system Wi-Fi settings."""


def _known_ssid(point: AccessPoint) -> str:
    if not point.ssid or point.ssid == '--':
        raise RuntimeError('Скрытая сеть: SSID неизвестен. Укажите сеть в настройках ОС.')
    return point.ssid


def _adapter(point: AccessPoint) -> str:
    return '' if point.adapter == 'Все адаптеры' else point.adapter


def _authentication(security: str) -> str:
    """Conservative classification. Enterprise/unknown are never provisioned automatically."""
    value = security.casefold()
    if any(marker in value for marker in ('enterprise', '802.1x', 'eap', 'корпоратив', 'предприят', 'wpa-eap')):
        return 'enterprise'
    if any(marker in value for marker in ('wpa3', 'sae')):
        return 'wpa3'
    if any(marker in value for marker in ('wpa2', 'wpa-', 'wpa ', 'psk', 'personal', 'личн')):
        return 'wpa2'
    if any(marker in value for marker in ('wep',)):
        return 'legacy'
    if value.strip() in ('', '—', '--', 'неизвестно'):
        return 'unknown'
    if any(marker in value for marker in ('open', 'открыт', 'none', 'без защиты')):
        return 'open'
    return 'unknown'


def _run(args: list[str], timeout: int = 45) -> str:
    return run_command(args, timeout=timeout)


def _windows_profile_xml(ssid: str, password: str | None) -> bytes:
    """Generate Windows WLAN profile XML for open/WPA2-Personal networks.

    Password is written only to a short-lived temporary XML file.
    """
    ns = 'http://www.microsoft.com/networking/WLAN/profile/v1'
    ET.register_namespace('', ns)
    root = ET.Element(f'{{{ns}}}WLANProfile')
    ET.SubElement(root, f'{{{ns}}}name').text = ssid
    config = ET.SubElement(root, f'{{{ns}}}SSIDConfig')
    name = ET.SubElement(config, f'{{{ns}}}SSID')
    ET.SubElement(name, f'{{{ns}}}hex').text = ssid.encode('utf-8').hex().upper()
    ET.SubElement(name, f'{{{ns}}}name').text = ssid
    ET.SubElement(root, f'{{{ns}}}connectionType').text = 'ESS'
    ET.SubElement(root, f'{{{ns}}}connectionMode').text = 'manual'
    msm = ET.SubElement(root, f'{{{ns}}}MSM')
    security = ET.SubElement(msm, f'{{{ns}}}security')
    auth = ET.SubElement(security, f'{{{ns}}}authEncryption')
    ET.SubElement(auth, f'{{{ns}}}authentication').text = 'WPA2PSK' if password is not None else 'open'
    ET.SubElement(auth, f'{{{ns}}}encryption').text = 'AES' if password is not None else 'none'
    ET.SubElement(auth, f'{{{ns}}}useOneX').text = 'false'
    if password is not None:
        shared = ET.SubElement(security, f'{{{ns}}}sharedKey')
        ET.SubElement(shared, f'{{{ns}}}keyType').text = 'passPhrase'
        ET.SubElement(shared, f'{{{ns}}}protected').text = 'false'
        ET.SubElement(shared, f'{{{ns}}}keyMaterial').text = password
    return ET.tostring(root, encoding='utf-8', xml_declaration=True)


def _windows_connect(point: AccessPoint, password: str | None) -> str:
    ssid = _known_ssid(point)
    iface = _adapter(point)
    profile_command = ['netsh', 'wlan', 'connect', f'name={ssid}', f'ssid={ssid}']
    if iface:
        profile_command.append(f'interface={iface}')
    if password is None:
        try:
            _run(profile_command, timeout=20)
            return 'Запрос на подключение через сохранённый профиль Windows отправлен.'
        except RuntimeError as exc:
            auth = _authentication(point.security)
            if auth == 'open':
                pass  # create an open-network profile below
            elif auth in ('wpa2', 'wpa3', 'enterprise', 'unknown', 'legacy'):
                if auth in ('enterprise', 'legacy'):
                    raise UnsupportedAuthentication('Для этой сети используйте системные настройки Wi-Fi Windows.') from exc
                raise PasswordRequired('Сохранённый профиль не найден или подключиться не удалось. Введите пароль сети.') from exc
    elif _authentication(point.security) != 'wpa2':
        raise UnsupportedAuthentication('Создание профиля поддерживается для WPA2-Personal. Для WPA3/Enterprise используйте настройки Windows.')

    # Newly added profiles persist in Windows WLAN settings just like system-created profiles.
    # A unique temp file is removed even if netsh fails.
    filename = ''
    try:
        fd, filename = tempfile.mkstemp(prefix='wifi_vendor_', suffix='.xml')
        with os.fdopen(fd, 'wb') as out:
            out.write(_windows_profile_xml(ssid, password))
        add = ['netsh', 'wlan', 'add', 'profile', f'filename={filename}', 'user=current']
        if iface:
            add.append(f'interface={iface}')
        _run(add, timeout=20)
        _run(profile_command, timeout=20)
    finally:
        if filename:
            try:
                os.unlink(filename)
            except OSError:
                pass
    return 'Профиль Wi-Fi создан, запрос на подключение Windows отправлен.'


def _linux_saved_connect(point: AccessPoint) -> str:
    # BSSID selects the chosen access point, even if multiple APs share one SSID.
    args = ['nmcli', '--wait', '35', 'device', 'wifi', 'connect', point.bssid]
    if _adapter(point):
        args += ['ifname', _adapter(point)]
    _run(args, timeout=42)
    return 'Команда подключения NetworkManager выполнена.'


def _linux_new_connect(point: AccessPoint, password: str) -> str:
    if _authentication(point.security) != 'wpa2':
        raise UnsupportedAuthentication('Автоматическое добавление пароля поддерживается для WPA2-Personal. Другие типы подключайте через настройки ОС.')
    if not 8 <= len(password) <= 63:
        raise ValueError('Пароль WPA2-Personal должен содержать от 8 до 63 символов.')
    ssid = _known_ssid(point)
    identifier = str(uuid.uuid4())
    profile_name = f'WiFiViewer-{identifier[:8]}'
    iface = _adapter(point) or '*'
    # Create profile WITHOUT a password in the command line, avoiding secrets in ps output.
    add = ['nmcli', 'connection', 'add', 'type', 'wifi', 'ifname', iface,
           'con-name', profile_name, 'connection.uuid', identifier,
           'ssid', ssid, 'wifi-sec.key-mgmt', 'wpa-psk']
    _run(add, timeout=25)
    temp_name = ''
    try:
        # `nmcli connection up ... passwd-file FILE` is supported by NetworkManager.
        # Use 0600 temporary file and remove it unconditionally.
        fd, temp_name = tempfile.mkstemp(prefix='wifi_vendor_secret_')
        with os.fdopen(fd, 'w', encoding='utf-8') as secret:
            secret.write(f'802-11-wireless-security.psk:{password}\n')
        args = ['nmcli', '--wait', '45', 'connection', 'up', 'uuid', identifier]
        if _adapter(point):
            args += ['ifname', _adapter(point)]
        args += ['ap', point.bssid, 'passwd-file', temp_name]
        _run(args, timeout=53)
    except Exception:
        try:
            _run(['nmcli', 'connection', 'delete', 'uuid', identifier], timeout=15)
        except RuntimeError:
            pass
        raise
    finally:
        if temp_name:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
    return 'NetworkManager создал профиль и выполнил команду подключения.'


def connect_wifi(point: AccessPoint, password: str | None = None, system: str | None = None) -> str:
    """Perform one explicitly requested connect attempt; never retry passwords."""
    _known_ssid(point)
    system = system or platform.system()
    if password is not None:
        if not 8 <= len(password) <= 63:
            raise ValueError('Пароль WPA2-Personal должен содержать от 8 до 63 символов.')
        if '\n' in password or '\r' in password:
            raise ValueError('Пароль не должен содержать символы перевода строки.')
    if system == 'Windows':
        return _windows_connect(point, password)
    if system == 'Linux':
        if password is not None:
            return _linux_new_connect(point, password)
        try:
            return _linux_saved_connect(point)
        except RuntimeError as exc:
            category = _authentication(point.security)
            if category == 'open':
                raise RuntimeError(f'Не удалось подключиться к открытой сети: {exc}') from exc
            if category in ('enterprise', 'legacy'):
                raise UnsupportedAuthentication('Для этой сети используйте системные настройки Wi-Fi Linux.') from exc
            raise PasswordRequired('Для подключения требуется пароль или сохранённый профиль сети.') from exc
    raise RuntimeError('Подключение поддерживается только на Windows и Linux (NetworkManager).')


def is_connected(point: AccessPoint, system: str | None = None) -> bool:
    """Check whether the chosen SSID/BSSID is the current association (best-effort)."""
    system = system or platform.system()
    try:
        if system == 'Linux':
            args = ['nmcli', '--terse', '--escape', 'yes', '--fields', 'IN-USE,BSSID',
                    'device', 'wifi', 'list', '--rescan', 'no']
            if _adapter(point):
                args += ['ifname', _adapter(point)]
            out = _run(args, timeout=12)
            for line in out.splitlines():
                fields = split_nmcli_line(line)
                if len(fields) == 2 and fields[0].strip() == '*' and normalize_bssid(fields[1]) == point.bssid:
                    return True
        elif system == 'Windows':
            out = _run(['netsh', 'wlan', 'show', 'interfaces'], timeout=12)
            ssid = None
            for line in out.splitlines():
                key, sep, value = line.partition(':')
                if not sep:
                    continue
                key = key.strip().casefold()
                value = value.strip()
                if key == 'ssid':
                    ssid = value
                if key == 'bssid' and ssid == point.ssid and normalize_bssid(value) == point.bssid:
                    return True
    except RuntimeError:
        pass
    return False


def connect_and_verify(point: AccessPoint, password: str | None = None,
                       system: str | None = None, verification_seconds: float = 8.0) -> tuple[str, bool]:
    system = system or platform.system()
    message = connect_wifi(point, password, system)
    deadline = time.monotonic() + verification_seconds
    while True:
        if is_connected(point, system):
            return message, True
        if time.monotonic() >= deadline:
            return message, False
        time.sleep(1.0)
