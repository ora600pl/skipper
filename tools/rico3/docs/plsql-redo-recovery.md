# Odzyskiwanie źródeł PL/SQL z redo i archivelogów

Nowa akcja `recover plsql from redo` działa offline na zwykłych plikach. Nie wymaga
połączenia z Oracle, LogMinera ani uprawnień SYS. Czyta wejście bez zapisu i tworzy
nowy katalog wynikowy. Pliki z ASM należy wcześniej wyeksportować, np. `asmcmd cp`.
Pracuj na stabilnej kopii logu, a nie na pliku właśnie zapisywanym przez LGWR.

Pomysł pochodzi z [artykułu Kamila Stawiarskiego z 2017 roku](https://blog.ora-600.pl/2017/05/28/how-to-recover-a-dropped-package-from-archvielogs-based-on-research-for-voodoo-engine/):
stare linie `SYS.SOURCE$` mogą przetrwać w undo zapisanym w redo. Implementacja
korzysta z zasad parsera native redo rozwijanego dla Charona: rekonstrukcja rekordów
przez granice bloków, katalogi długości pól wektorów, para `OBJ#/DATAOBJ#` z `5.1`,
Oracle NUMBER i powiązanie obrazu wiersza z transakcją.
Nie wykorzystuje uproszczonych, stałych przesunięć względem wzorca `301:301`.

## Przypadek VOODOO.CHR_AGENT_PKG

Najpierw ustal identyfikatory w **PDB, w którym jest pakiet**. Te zapytania są
wyłącznie odczytowe; wynik można przekazać razem z kopiami archivelogów.

```sql
select sys_context('USERENV','CON_ID') as con_id,
       sys_context('USERENV','CON_NAME') as con_name from dual;

select object_id, data_object_id
from dba_objects
where owner = 'SYS' and object_name = 'SOURCE$' and object_type = 'TABLE';

select owner, object_name, object_type, object_id, status
from dba_objects
where owner = 'VOODOO' and object_name = 'CHR_AGENT_PKG'
  and object_type in ('PACKAGE', 'PACKAGE BODY');
```

`SOURCE$.OBJ#` zawiera identyfikator **obiektu kodu**, a nie segmentu `SOURCE$`.
PACKAGE i PACKAGE BODY mają różne identyfikatory. Do odzyskania ciała po `CREATE OR
REPLACE PACKAGE BODY` wybierz `OBJECT_ID` wiersza PACKAGE BODY. Po DROP/recreate
identyfikator mógł się zmienić: wtedy pomiń `object_ids` albo ustaw `[]`, aby wykonać
rozpoznanie wszystkich źródeł w wybranym kontenerze. Nazwę pakietu można rozpoznać
w pierwszej linii `images.jsonl`; właściciel nie jest rekonstruowany z `OBJ$`/`USER$`.
Sama nazwa w tekście nie stanowi potwierdzenia właściciela.

Przykład parametrów (liczby poniżej są **z laboratorium**, należy je zastąpić):

```json
{
  "action": "recover plsql from redo",
  "workdir": "/recovery",
  "data_files": ["archive_001.arc", "archive_002.arc"],
  "redo": {
    "source_object_id": 377,
    "source_data_object_id": 377,
    "container_id": 3,
    "object_ids": [76251],
    "output_dir": "chr-agent-attempt-01",
    "max_images": 1000000
  }
}
```

```bash
cargo build --release
./target/release/rico3 --param-file /recovery/params.json
```

`workdir` musi istnieć. Względne ścieżki wejściowe i `output_dir` są rozwiązywane
względem `workdir`. Można podać ścieżki bezwzględne. Opcjonalne `start_scn` oraz
`end_scn` filtrują SCN wektorów obustronnie włącznie. Zbyt wąski zakres może uciąć
część kompilacji. `--parallel` pozostaje opcją dotychczasowych akcji; ten skaner
czyta logi sekwencyjnie, buforując jeden rekord (maksymalnie 16 MiB) i wybrane obrazy
wierszy, ograniczone przez `max_images`. Limit dotyczy obrazów przed deduplikacją.

## Wynik

- `images.jsonl`: każdy obraz z plikiem, RBA, indeksem wektora, SCN, SubSCN, XID,
  kontenerem, identyfikatorem kodu, numerem linii i kierunkiem `before`/`after`.
  `source_hex` zachowuje dokładne bajty; `source_utf8` jest null, jeśli nie są UTF-8.
- `report.json`: parametry, DBID, sekwencje i statystyki plików, problemy skanowania,
  liczba duplikatów, kandydaci wersji, brakujące zakresy i sprzeczne numery linii.
- `con<id>_obj<id>_<xid>_before.source`: tekst sprzed usunięcia wierszy.
  `after.source` zawiera nowe źródło z INSERT/QMI. Bajty są łączone według `LINE`,
  bez dodawania separatorów, konwersji kodowania lub dopisywania SQL.

Kandydat powstaje osobno dla `(CON_ID, OBJ#, XID, before/after)`. Nie łączymy linii
z różnych transakcji ani starej wersji z nową. Identyczne zdarzenia z powtarzających
się kopii archiwów są usuwane. Konflikt dwóch wartości dla tej samej linii lub luka
numeracji uniemożliwia zapis złożonego `.source`; obrazy pozostają w JSONL.

Status `contiguous_candidate_tail_unverified` oznacza ciąg linii zaczynający się
od 1. **Nie dowodzi kompletności końca pakietu.** Źródła wymagają przeglądu; format
SOURCE$ nie niesie niezależnej oczekiwanej liczby linii. Narzędzie nie dopisuje
brakujących linii ani nie wykonuje odzyskanego kodu. Raport nie rozstrzyga COMMIT,
ROLLBACK ani rollback do savepointu: to obrazy dowodowe, nie zatwierdzona historia
DDL. Odzyskany fragment może pochodzić również z transakcji wycofanej.

Kod zakończenia: 0 = znaleziono obrazy i nie wykryto problemów skanowania, 1 = błąd,
brak dopasowań albo niepełny skan/nieobsługiwana zmiana SOURCE$. Przy częściowym
wyniku zachowane są pliki dowodowe, a `scan_incomplete` ma wartość true. Kod 0 nie
jest gwarancją kompletności pakietu. Istniejący katalog wynikowy nigdy nie jest
nadpisywany — na kolejną próbę wybierz nową nazwę.

## Granice obsługi

Potwierdzono natywny log Oracle **19.32 AArch64 little-endian**, 512-bajtowe bloki,
32-bajtowe nagłówki wektorów, `5.1` z pełnym starym wierszem KDO IRP, `11.2`,
`11.3`, `11.11` (QMI). Testy syntetyczne obejmują ramkowanie 512/1024/4096 bajtów
oraz kontynuację przez wiele bloków. To nie jest potwierdzenie innych wersji Oracle
ani platform. W osobnym przypadku Oracle 23.9 odzyskano ciało pakietu
387-liniowe, ale pełny skan logu raportował nieobsługiwane rekordy; szczegóły
są w raporcie walidacji. Kontrolowane są sumy XOR16 bloków, nagłówki i numer sekwencji; logi
bez tego formatu/sum mogą być odrzucone.

Nie odtwarzamy sparse UPDATE, wierszy łańcuchowych/migrowanych, skompresowanego lub
zaszyfrowanego redo ani rekordów przeciętych granicą **dwóch plików**. Wykryta
nieobsługiwana zmiana SOURCE$ jest raportowana. Wrapped PL/SQL zachowuje bajty
wrapped — nie jest automatycznie odwijany. `.source` zachowuje kodowanie bazy.

DBID jest sprawdzany między plikami. Podawaj logi z **jednego wcielenia RESETLOGS
i jednego wątku redo**; tych dwóch identyfikatorów parser jeszcze nie weryfikuje.
Brakujące archiwa nie są automatycznie wykrywane. Nie dostarczaj logów z różnych
baz/inkarnacji w jednym przebiegu. Jeśli log nadpisania został utracony lub potrzebne
obrazy nie zostały zapisane, parser nie może ich odtworzyć.

## Powtarzalny test bez Oracle

Z katalogu repozytorium:

```bash
cargo test
cargo run -- --param-file examples/recover-plsql-lab.json
cmp tests/fixtures/plsql_redo/original.source \
  plsql-recovery-demo/con3_obj76251_01000e00aa050000_before.source
```

Testy CLI używają prawdziwego archiwum z symulacji, a nie jego tekstowego dumpu.
Szczegóły i wynik kompilacji są w [raporcie laboratorium](plsql-redo-validation.md).
