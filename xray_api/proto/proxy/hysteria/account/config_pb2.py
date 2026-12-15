# -*- coding: utf-8 -*-
# Generated-style protocol buffer code for Xray-core's
# ``xray.proxy.hysteria.account.Account`` message.
"""Protocol buffer code for proxy/hysteria/account/config.proto (Account only).

Xray-core defines ``Account`` in ``proxy/hysteria/account/config.proto`` as::

    message Account {
      string auth = 1;
    }

(package ``xray.proxy.hysteria.account``; verified against the descriptor
embedded in the pinned 26.11.9 binary.) Only ``Account`` is needed
client-side: it is the TypedMessage the Handler API carries on AddUser.
"""
from google.protobuf import descriptor_pool as _descriptor_pool
from google.protobuf import message_factory as _message_factory
from google.protobuf import symbol_database as _symbol_database

_sym_db = _symbol_database.Default()

DESCRIPTOR = _descriptor_pool.Default().AddSerializedFile(b'\n#proxy/hysteria/account/config.proto\x12\x1bxray.proxy.hysteria.account"\x1d\n\x07Account\x12\x12\n\x04auth\x18\x01 \x01(\tR\x04authb\x06proto3')

Account = _message_factory.GetMessageClass(
    DESCRIPTOR.message_types_by_name['Account'])
_sym_db.RegisterMessage(Account)
