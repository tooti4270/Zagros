# -*- coding: utf-8 -*-
# Generated-style protocol buffer code for the patched Xray core's
# ``xray.proxy.naive.Account`` message. DO NOT EDIT BY HAND — regenerate
# from the descriptor below if the patched core's account shape changes.
"""Protocol buffer code for proxy/naive/config.proto (Account only).

Upstream XTLS/Xray-core has no naive protocol, so the stock proto tree
this package was generated from has no naive module. The patched core
(the NAIVE track — see app/cores/drivers/xray/naive_track.py) defines
``Account`` in ``proxy/naive/config.proto`` as::

    message Account {
      string password = 1;
      string username = 2;   // empty = "use the account email"
    }

Only ``Account`` is needed client-side: it is the TypedMessage the
Handler API carries on AddUser. The serialized descriptor below encodes
exactly that message — same package, same field numbers and types — so
the wire bytes are identical to the patched core's own generated code.
"""
from google.protobuf import descriptor_pool as _descriptor_pool
from google.protobuf import message_factory as _message_factory
from google.protobuf import symbol_database as _symbol_database
# @@protoc_insertion_point(imports)

_sym_db = _symbol_database.Default()

DESCRIPTOR = _descriptor_pool.Default().AddSerializedFile(b'\n\x18proxy/naive/config.proto\x12\x10xray.proxy.naive"A\n\x07Account\x12\x1a\n\x08password\x18\x01 \x01(\tR\x08password\x12\x1a\n\x08username\x18\x02 \x01(\tR\x08usernameb\x06proto3')

Account = _message_factory.GetMessageClass(
    DESCRIPTOR.message_types_by_name['Account'])
_sym_db.RegisterMessage(Account)
# @@protoc_insertion_point(module_scope)
