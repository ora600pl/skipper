whenever sqlerror exit failure rollback
set echo on
alter session set container=RICK1;
alter session set current_schema=RICO3_REDO_LAB_260928;
create or replace package body                       CHR_AGENT_PKG as
  function version_label return varchar2 is
  begin
    return 'RICO3_ORIGINAL_260928';
  end;
  -- A long source line exercises redo continuation block headers: 0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ
  function lost_function(p_value number) return number is
    l_value number := p_value * 42;
  begin
    -- Zażółć gęślą jaźń: preserve database character bytes.
    if l_value < 0 then
      return -l_value;
    end if;
    return l_value + 7;
  end;
end CHR_AGENT_PKG;
/
select status from dba_objects where owner='RICO3_REDO_LAB_260928' and object_type='PACKAGE BODY';
select RICO3_REDO_LAB_260928.CHR_AGENT_PKG.version_label as recovered_version, RICO3_REDO_LAB_260928.CHR_AGENT_PKG.lost_function(2) as recovered_result from dual;
exit
