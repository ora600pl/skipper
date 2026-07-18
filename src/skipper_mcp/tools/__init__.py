from .focs_vm import register
from .oracle_view import register as register_oracle_view
from .oracle_structure import register as register_oracle_structure
from .oracle_debug import register as register_oracle_debug
from .oracle_select import register as register_oracle_select
from .oracle_password import register as register_oracle_password
from .rico2 import register as register_rico2


def register_all(registry):
    register(registry)
    register_oracle_view(registry)
    register_oracle_structure(registry)
    register_oracle_debug(registry)
    register_oracle_select(registry)
    register_oracle_password(registry)
    register_rico2(registry)
