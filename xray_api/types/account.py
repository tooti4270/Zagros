from abc import ABC, abstractmethod 
from enum import Enum
from uuid import UUID

from pydantic import BaseModel, field_validator

from ..proto.common.serial.typed_message_pb2 import TypedMessage
from ..proto.proxy.hysteria.account.config_pb2 import \
    Account as HysteriaAccountPb2
from ..proto.proxy.masque.config_pb2 import \
    Account as MasqueAccountPb2
from ..proto.proxy.naive.config_pb2 import \
    Account as NaiveAccountPb2
from ..proto.proxy.shadowsocks.config_pb2 import \
    Account as ShadowsocksAccountPb2
from ..proto.proxy.shadowsocks.config_pb2 import \
    CipherType as ShadowsocksCiphers
from ..proto.proxy.trojan.config_pb2 import Account as TrojanAccountPb2
from ..proto.proxy.vless.account_pb2 import Account as VLESSAccountPb2
from ..proto.proxy.vmess.account_pb2 import Account as VMessAccountPb2
from .message import Message


class Account(BaseModel, ABC):
    email: str
    level: int = 0

    @property
    @abstractmethod
    def message(self):
        pass

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} {self.email}>"


class VMessAccount(Account):
    id: UUID

    @property
    def message(self):
        return Message(VMessAccountPb2(id=str(self.id)))


class XTLSFlows(Enum):
    NONE = ''
    VISION = 'xtls-rprx-vision'


class VLESSAccount(Account):
    id: UUID
    flow: XTLSFlows = XTLSFlows.NONE

    @property
    def message(self):
        return Message(VLESSAccountPb2(id=str(self.id), flow=self.flow.value))


class TrojanAccount(Account):
    password: str
    flow: XTLSFlows = XTLSFlows.NONE

    @property
    def message(self):
        return Message(TrojanAccountPb2(password=self.password))


class NaiveAccount(Account):
    """NaiveProxy account (patched Xray core only — the NAIVE track).

    ``username`` is the HTTP Basic username the client presents; empty
    means the core falls back to the account email, which stays the
    accounting identity either way.
    """
    password: str
    username: str = ""

    @field_validator("username", mode="before")
    @classmethod
    def _none_username_is_empty(cls, value):
        # Account settings legitimately carry username=None (the stored
        # NaiveSettings model declares it Optional); None means the same
        # as "": fall back to the account email.
        return "" if value is None else value

    @property
    def message(self):
        return Message(NaiveAccountPb2(password=self.password,
                                       username=self.username))


class MasqueAccount(Account):
    """MASQUE CONNECT-IP account (Xray-core >= v26.9.30).

    The account email IS the HTTP Basic username the client presents
    (the core has no separate username field), and stays the accounting
    identity. Removing the user via the Handler API closes that user's
    live tunnels immediately (upstream contract).
    """
    password: str

    @property
    def message(self):
        return Message(MasqueAccountPb2(password=self.password))


class HysteriaAccount(Account):
    """Hysteria 2 account (Xray-native ``hysteria`` inbound).

    ``auth`` is the password the client presents in the QUIC handshake
    (hy2:// userinfo); the email stays the accounting identity.
    Removing the user via the Handler API rejects new handshakes and
    closes the validator entry for that auth string.
    """
    password: str

    @property
    def message(self):
        return Message(HysteriaAccountPb2(auth=self.password))


class ShadowsocksMethods(Enum):
    AES_128_GCM = 'aes-128-gcm'
    AES_256_GCM = 'aes-256-gcm'
    CHACHA20_POLY1305 = 'chacha20-ietf-poly1305'


class ShadowsocksAccount(Account):
    password: str
    method: ShadowsocksMethods = ShadowsocksMethods.CHACHA20_POLY1305

    @property
    def cipher_type(self):
        return self.method.name

    @property
    def message(self):
        return Message(ShadowsocksAccountPb2(password=self.password, cipher_type=self.cipher_type))
