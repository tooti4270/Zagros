# -*- coding: utf-8 -*-
# Generated-style protocol buffer code for Xray-core's
# ``xray.proxy.masque.Account`` message. DO NOT EDIT BY HAND — regenerate
# from the descriptor below if the core's account shape changes.
"""Protocol buffer code for proxy/masque/config.proto (Account only).

Xray-core >= v26.9.30 defines ``Account`` in ``proxy/masque/config.proto``
as::

    message Account {
      string password = 1;
    }

(package ``xray.proxy.masque``; verified against the descriptor embedded
in the pinned 26.11.9 binary.) Only ``Account`` is needed client-side: it
is the TypedMessage the Handler API carries on AddUser. The serialized
descriptor below encodes exactly that message — same package, same field
number and type — so the wire bytes are identical to the core's own
generated code.
"""
from google.protobuf import descriptor_pool as _descriptor_pool
from google.protobuf import message_factory as _message_factory
from google.protobuf import symbol_database as _symbol_database
# @@protoc_insertion_point(imports)

_sym_db = _symbol_database.Default()

DESCRIPTOR = _descriptor_pool.Default().AddSerializedFile(b'\n\x19proxy/masque/config.proto\x12\x11xray.proxy.masque"%\n\x07Account\x12\x1a\n\x08password\x18\x01 \x01(\tR\x08passwordb\x06proto3')

Account = _message_factory.GetMessageClass(
    DESCRIPTOR.message_types_by_name['Account'])
_sym_db.RegisterMessage(Account)
# @@protoc_insertion_point(module_scope)
