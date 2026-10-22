whenever sqlerror exit failure rollback
set echo on feedback on pagesize 100 linesize 220 trimspool on
alter session set container=RICK1;
-- The schema is dedicated to this test; never run against VOODOO.
create or replace package RICO3_REDO_LAB_260928.CHR_AGENT_PKG as
  function version_label return varchar2;
  function lost_function(p_value number) return number;
end CHR_AGENT_PKG;
/
create or replace package body RICO3_REDO_LAB_260928.CHR_AGENT_PKG as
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
select object_id, object_type, status from dba_objects where owner='RICO3_REDO_LAB_260928' order by object_id;
set heading off feedback off pagesize 0 linesize 32767 echo off
spool /tmp/rico3-original-260928.hex
select rawtohex(utl_raw.cast_to_raw(text)) from dba_source where owner='RICO3_REDO_LAB_260928' and name='CHR_AGENT_PKG' and type='PACKAGE BODY' order by line;
spool off
set heading on feedback on pagesize 100 echo on
alter session set container=CDB$ROOT;
alter system archive log current;
select current_scn as before_overwrite_scn from v$database;
alter session set container=RICK1;
-- Simulate Save in SQL Developer with the second function deleted.
create or replace package body RICO3_REDO_LAB_260928.CHR_AGENT_PKG as
  function version_label return varchar2 is
  begin
    return 'RICO3_TRUNCATED_260928';
  end;
end CHR_AGENT_PKG;
/
select object_id, object_type, status from dba_objects where owner='RICO3_REDO_LAB_260928' order by object_id;
alter session set container=CDB$ROOT;
alter system archive log current;
select sequence#, first_change#, next_change#, name from v$archived_log where completion_time > sysdate-5/1440 order by sequence#;
exit
