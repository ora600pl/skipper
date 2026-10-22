# Walidacja RICO3 PL/SQL redo — 2026-09-28

## Symulacja na żywej bazie

Oracle 19.32 EE, AArch64 little-endian, CDB RICK, PDB RICK1 (CON_ID=3), DBID
1203622871. Osobny schemat `RICO3_REDO_LAB_260928`, bez możliwości logowania.
Ta część opisuje wyłącznie symulację; późniejsze odzyskanie rzeczywistego pakietu
opisano osobno poniżej.

1. Utworzono specyfikację i ciało `CHR_AGENT_PKG`. Oryginał miał 16 linii,
   1071 bajtów, funkcję `lost_function`, polskie znaki i długą linię komentarza.
2. Pobrano niezależny wzorzec przez `DBA_SOURCE`, jako hex bajtów kolumny TEXT.
3. Zamknięto wcześniejszy log. Nadpisano ciało wersją 6-liniową bez drugiej funkcji,
   symulując zapis uszkodzonej zawartości w SQL Developer. Oracle zapisał ciało
   ze statusem INVALID.
4. Wyeksportowano wyłącznie archiwum nadpisania, sekwencja 159, 47616 bajtów:
   `+DATA/RICK/ARCHIVELOG/2026_09_28/thread_1_seq_159.425.1245179741`.
5. Uruchomiono **lokalny binarny RICO3** na tym pliku. Odczytał 143 rekordy,
   odzyskał 22 obrazy SOURCE$: 16 `before`, 6 `after`, bez błędów parsera.
6. Stary tekst był identyczny bajt po bajcie z niezależnym wzorcem. Został ponownie
   skompilowany tylko w schemacie laboratoryjnym. Status VALID,
   `version_label = RICO3_ORIGINAL_260928`, `lost_function(2) = 91`.

To potwierdza odzyskanie z **undo operacji nadpisania**, bez archiwum zawierającego
pierwotne utworzenie poprawnego kodu.

## Identyfikatory i dowody

| Pole | Wartość |
|---|---|
| SYS.SOURCE$ OBJ#/DATAOBJ# | 377 / 377 |
| PACKAGE / PACKAGE BODY OBJ# | 76250 / 76251 |
| XID nadpisania, bajty little-endian | 01000e00aa050000 |
| SCN zmian źródła | 7696865 |
| Pierwsze DELETE RBA | 0000009f.0000000e.0050 |
| SHA-256 archiwum nadpisania | cd2b420879a12d16ee1ed77fc6197bfb7b75842697e4a1060152d067b27f06b1 |
| SHA-256 źródła przed awarią i odzyskanego | a19de13d444c373017ae9e97468e5a143904a96aa2b2aa53582e421c9e06ea77 |
| SHA-256 uszkodzonej wersji | 350ff262e6de25c16688a59ad4b058ff2bfe31acf9775fbc42022ca9cc348f46 |

Archiwum i wzorzec: `tests/fixtures/plsql_redo/`. Skrypty i zapis przebiegu:
`lab/setup.sql`, `lab/simulate_overwrite.sql`, `lab/restore-lab.sql`,
[logi z laboratorium upstream](https://github.com/ora600pl/rico3/tree/5c12db1a3243be8e2b168bdde3dc514adf7993da/lab). SQL*Plus wymaga
`NLS_LANG=AMERICAN_AMERICA.AL32UTF8`, aby nie uszkodzić polskich znaków przy wejściu.
Skrypty dotyczą wyłącznie tego laboratorium; schema pozostaje z poprawnym pakietem.

Niezależny dekoder MCP Skipper `oracle_redo_changes` na tym samym archiwum wskazał
143 rekordy, 17 rekordów dopasowanych do SOURCE$, 22 zdarzenia, zero błędów dekodera,
XID `01000E00AA050000`, COMMIT_SCN 7696866. RICO3 nie wykorzystuje odpowiedzi MCP
jako wejścia. Jego własny raport celowo nie deklaruje statusu transakcji.

W Ghidrze odczytano `kdoirp` pod `0c301650` z programu `/oracle` (19.32 AArch64).
Dekompilacja koreluje obsługę wiersza z jego flagami i wywołaniem `kdrwri`.
To pomocnicza korelacja statyczna, nie dowód pełnego formatu redo; kryterium poprawności
stanowią rzeczywiste bajty archiwum, porównanie wzorca i kompilacja w Oracle.

## Automatyczna regresja

`cargo build --release --offline` zakończone poprawnie; przykład JSON uruchomiono
wersją release, a `cmp` potwierdził zgodność odzyskanego źródła z wzorcem.

`cargo test --offline`: 24 testy, w tym dotychczasowe testy datafile RICO3.
Obejmują prawdziwe archiwum nadpisania, porównanie wszystkich bajtów, filtrowanie
CON_ID/OBJ#/SCN, powtórzone logi, mieszanie DBID, ochronę istniejącego wyniku, uszkodzoną sumę bloku,
ucięcie wejścia, luki i konflikty linii, oddzielanie XID, Oracle NUMBER, SCN oraz
syntetyczne rekordy przechodzące przez wiele bloków 512/1024/4096 bajtów.

Zakres jest celowo opisany w [instrukcji](plsql-redo-recovery.md). Nie deklarujemy
odtworzenia zatwierdzonej historii transakcji ani obsługi każdej wersji Oracle.

## Oddzielny przypadek odzyskania na Oracle 23.9

Na Oracle 23ai Free 23.9 odzyskano wcześniejsze ciało pakietu z kopii bieżącego
online redo: 387 linii i 21723 bajty wobec 203 linii i 11718 bajtów po nadpisaniu.
Obrazy przed/po pochodziły z jednej transakcji. Starsza wersja miała ciągłą numerację
1–387 i nazwane zakończenie pakietu; obraz po zmianie był identyczny bajtowo
z aktualnym DBA_SOURCE. SELECT SCN_TO_TIMESTAMP powiązał zmianę z czasem ostatniego
DDL. Pakiet w bazie pozostał INVALID z niezmienionym LAST_DDL_TIME.

Na tej bazie wykonano wyłącznie SELECT-y. Nie wymuszano log switch/archive ani nie
kompilowano lub wykonywano odzyskanego kodu. Zapisano go tylko do pliku tekstowego.

Pełny skan logu był częściowy: raportował również nieobsługiwane rekordy i formaty
undo. Ten wynik potwierdza odzyskanie wskazanego obiektu, nie pełną obsługę 23ai.
Skan logów innej instancji 26ai także wykazał ograniczenia dekodera. Prywatny kod,
logi i raporty incydentu nie są publikowane; w repozytorium pozostaje tylko osobny
fixture laboratoryjny Oracle 19.32.
