whenever sqlerror exit failure rollback
-- Run once, on the RICK1 laboratory PDB only.
-- A collision fails instead of reusing an existing schema.
alter session set container=RICK1;
create user RICO3_REDO_LAB_260928 no authentication;
exit
