from .focs_vm import register
from .focs_file import register as register_focs_file
from .oracle_view import register as register_oracle_view
from .oracle_structure import register as register_oracle_structure
from .oracle_debug import register as register_oracle_debug
from .oracle_select import register as register_oracle_select
from .oracle_sysdba import register as register_oracle_sysdba
from .oracle_password import register as register_oracle_password
from .oracle_redo import register as register_oracle_redo
from .oracle_unwrap import register as register_oracle_unwrap
from .rico2 import register as register_rico2
from .rico3 import register as register_rico3
from .oracle_files import register as register_oracle_files
from .oracle_redo_headers import register as register_redo_headers
from .elf import register as register_elf


def register_all(registry):
    register(registry)
    register_focs_file(registry)
    register_oracle_view(registry)
    register_oracle_structure(registry)
    register_oracle_debug(registry)
    register_oracle_select(registry)
    register_oracle_sysdba(registry)
    register_oracle_password(registry)
    register_oracle_redo(registry)
    register_oracle_unwrap(registry)
    register_rico2(registry)
    register_rico3(registry)
    register_oracle_files(registry)
    register_redo_headers(registry)
    register_elf(registry)
