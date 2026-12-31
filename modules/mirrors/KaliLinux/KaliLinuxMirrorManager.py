import logging

from modules.Aria2Manager import Aria2Manager
from modules.mirrors.GenericMirror import GenericMirror
from modules.mirrors.GenericMirrorManager import GenericMirrorManager
from modules.mirrors.KaliLinux.KaliLinuxHTTP import KaliLinuxHTTP
from modules.mirrors.KaliLinux.KaliLinuxTorrent import KaliLinuxTorrent


class KaliLinuxMirrorManager(GenericMirrorManager):
    def __init__(self, arch, edition) -> None:
        mirrors: list[GenericMirror] = []
        if Aria2Manager.is_available():
            mirrors.append(KaliLinuxTorrent(arch, edition))
        else:
            logging.info("Using HTTPS for Kali Linux because aria2c is unavailable.")
        mirrors.append(KaliLinuxHTTP(arch, edition))
        super().__init__(mirrors)
