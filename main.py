# Hvad gør denne kode og hvorfor er det nødvendigt?
'''
Den læser "serveren og api logs" eller bare de filer som vi har fået tilsendt.
Derudover har vi nogle betingelser eller "sikkerhedshændelser" som vi skal have fået ud af de logfiler, uden vi ved det på forhånd hvordan de kommer til at se ud.
Vi ved fx. bare at det er logfiler

Det bruger vi regex til da det er langt nemmere at skrive patterns til det, og hvor vi har mulighed for at parse det fra logfilerne vi gerne vil have

Til sidst i koden har vi gjort så den vil gemme 2 nye filer i en seperat mappe som hedder "nye gemte logs"
Der har vi en .CSV fil (Comma Seperated Values) som vi bruger til index af filen så det kan trækkes ud.
Derudover har vi en mere læsevenlig .log fil, som et menneske har langt nemmere ved at læse end en .CSV fil.

Vi har bare valgt at lave 2 filer for smag og behov.
'''
import csv
import re
import sys
from pathlib import Path
'''
De imports vi har:

import csv: Til den "Comma Seperated Value" vi har som en ekstra fil
import re: Til arbejde med regex så vores re.compile fungere, vores patterns fungere osv. 
import sys: Gør det mere overskueligt med fx "sys.stderr" ved at skrive fejl og advarsler til den fejlkanal i stedet for sammen med den normale rapport
from pathlib import Path: Til vores folders og logfiler"
'''

# DETTE ER BARE EN TEST

# Alle stier laves ud fra placeringen af denne Python-fil.
BASE_DIR = Path(__file__).resolve().parent
LOGS_DIR = BASE_DIR / "logs"
OUTPUT_DIR = BASE_DIR / "nye gemte logs"
SAVED_REPORT_FILE = OUTPUT_DIR / "Nye gemte logs.log"
SAVED_CSV_FILE = OUTPUT_DIR / "Nye gemte logs.csv"

# Regex-mønstrene beskriver formatet for én loglinje.
# De navngivne grupper (fx timestamp og message) bliver til felter ved parsing.
PATTERN_LINUX = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) "
    r"(?P<host>[\w.-]+) (?P<process>[\w.-]+)(?:\[(?P<process_id>\d+)\])?: "
    r"(?P<message>.+)$"
)
PATTERN_B2B = re.compile(
    r"^timestamp=[^|]+\|client_id=[^|]+\|source_ip=[^|]+\|action=[^|]+"
    r"\|request_id=[^|]+(?:\|order_id=[^|]+)?"
    r"(?:\|product_id=[^|]+\|quantity=[^|]+)?"
    r"\|auth_status=[^|]+\|result=[^|]+(?:\|reason=[^|]+)?$"
)

LINUX_EVENT_TYPES = (
    "Mislykkede SSH-login",
    "Loginforsøg med ukendte brugere",
    "Mislykkede sudo-autentificeringer",
)
B2B_EVENT_TYPES = (
    "AUTHENTICATION_FAILED",
    "AUTHORIZATION_FAILED",
    "RATE_LIMIT_EXCEEDED",
)
CSV_FIELDS = (
    "log_type",
    "source_file",
    "timestamp",
    "host",
    "process",
    "process_id",
    "message",
    "client_id",
    "source_ip",
    "action",
    "request_id",
    "order_id",
    "product_id",
    "quantity",
    "auth_status",
    "result",
    "reason",
    "security_event",
    "validation_errors",
)


def identify_linux_security_event(log_data):
    # Find en af de kendte sikkerhedshændelser i en Linux-log.
    message = log_data["message"]
    if log_data["process"] == "sshd":
        if re.search(r"\bInvalid user \S+", message) or re.search(
            r"\bFailed password for invalid user \S+", message
        ):
            return LINUX_EVENT_TYPES[1]
        if re.search(r"\bFailed password for \S+", message):
            return LINUX_EVENT_TYPES[0]
    if log_data["process"] == "sudo" and (
        "authentication failure" in message or "incorrect password attempts" in message
    ):
        return LINUX_EVENT_TYPES[2]
    return None


def parse_linux_log(line):
    # Kontrollér en Linux-linje, og lav den om til en dictionary.
    match = PATTERN_LINUX.fullmatch(line)
    if not match:
        return None

    # Regexen deler linjen op i felter. Proces-ID gemmes som et heltal.
    entry = match.groupdict()
    if entry["process_id"] is not None:
        entry["process_id"] = int(entry["process_id"])
    entry["security_event"] = identify_linux_security_event(entry)
    entry["validation_errors"] = []
    return entry


def parse_b2b_log(line):
    # Kontrollér en B2B-linje, og lav felterne om til en dictionary
    if not PATTERN_B2B.fullmatch(line):
        return None

    # B2B-felter er skrevet som nøgle=værdi og adskilt med |.
    fields = {}
    errors = []
    for field in line.split("|"):
        key, value = field.split("=", 1)
        value = value.strip()
        if key in fields:
            errors.append(f"Feltet {key} forekommer flere gange")
        fields[key] = value

    required_fields = (
        "timestamp",
        "client_id",
        "source_ip",
        "action",
        "request_id",
        "auth_status",
        "result",
    )
    missing_fields = []
    for key in required_fields:
        if not fields.get(key):
            missing_fields.append(key)

    if missing_fields:
        errors.append(f"Manglende værdier: {', '.join(missing_fields)}")

    if ("product_id" in fields) != ("quantity" in fields):
        errors.append("product_id og quantity skal forekomme sammen")
    if "quantity" in fields:
        try:
            fields["quantity"] = int(fields["quantity"])
            if fields["quantity"] <= 0:
                errors.append("quantity skal være større end 0")
        except ValueError:
            errors.append("quantity skal være et heltal")

    fields["security_event"] = (
        fields["result"] if fields["result"] in B2B_EVENT_TYPES else None
    )
    fields["validation_errors"] = errors
    return fields


def find_log_files():
    # Find alle .log-filer i inputmappen.
    if not LOGS_DIR.is_dir():
        raise FileNotFoundError(f"Logmappen findes ikke: {LOGS_DIR}")
    log_files = []
    for path in LOGS_DIR.iterdir():
        if path.is_file() and path.suffix.lower() == ".log":
            log_files.append(path)
    return sorted(log_files)


def load_log_files():
    # Læs logfilerne, genkend formatet, og returnér de gyldige registreringer.
    linux_entries = []
    b2b_entries = []
    total_lines = 0
    skipped_lines = 0
    log_files = find_log_files()
    if not log_files:
        raise FileNotFoundError(f"Der blev ikke fundet nogen .log-filer i {LOGS_DIR}")

    for log_file in log_files:
        try:
            with log_file.open("r", encoding="utf-8-sig") as input_file:
                lines = list(enumerate(input_file, start=1))
        except (OSError, UnicodeError) as error:
            print(f"Fejl: kunne ikke læse {log_file.name}: {error}", file=sys.stderr)
            continue

        candidates = []
        has_linux_format = False
        has_b2b_format = False
        for line_number, raw_line in lines:
            line = raw_line.strip()
            if not line:
                continue
            total_lines += 1
            if PATTERN_LINUX.fullmatch(line):
                has_linux_format = True
                candidates.append((line_number, line))
            elif PATTERN_B2B.fullmatch(line):
                has_b2b_format = True
                candidates.append((line_number, line))

        # En fil skal indeholde ét format, så den kan behandles konsekvent.
        if has_linux_format and has_b2b_format:
            print(
                f"Fejl: {log_file.name} indeholder begge logformater; "
                "filen springes over.",
                file=sys.stderr,
            )
            for line_number, raw_line in lines:
                if raw_line.strip():
                    skipped_lines += 1
            continue
        if not has_linux_format and not has_b2b_format:
            print(
                f"Ukendt logformat, filen springes over: {log_file.name}",
                file=sys.stderr,
            )
            for line_number, raw_line in lines:
                if raw_line.strip():
                    skipped_lines += 1
            continue

        if has_linux_format:
            log_type = "linux"
            print(f"Behandler Linux-server-log: {log_file.name}")
        else:
            log_type = "b2b"
            print(f"Behandler B2B-API-log: {log_file.name}")

        matched_line_numbers = []
        for line_number, line in candidates:
            matched_line_numbers.append(line_number)

        for line_number, raw_line in lines:
            line = raw_line.strip()
            if line and line_number not in matched_line_numbers:
                print(
                    f"Ugyldigt eller ukendt logformat i {log_file.name}, "
                    f"linje {line_number}: {line}",
                    file=sys.stderr,
                )
                skipped_lines += 1

        for line_number, line in candidates:
            if log_type == "linux":
                entry = parse_linux_log(line)
            else:
                entry = parse_b2b_log(line)

            if entry is None:
                skipped_lines += 1
                continue
            entry["source_file"] = log_file.name
            entry["log_type"] = log_type
            if entry["validation_errors"]:
                print(
                    f"Valideringsadvarsel i {log_file.name}, linje {line_number}: "
                    f"{'; '.join(entry['validation_errors'])}",
                    file=sys.stderr,
                )
            if log_type == "linux":
                linux_entries.append(entry)
            else:
                b2b_entries.append(entry)

    if not linux_entries and not b2b_entries:
        raise ValueError("Ingen gyldige logregistreringer blev fundet.")
    return linux_entries, b2b_entries, total_lines, skipped_lines


def make_security_overview(entries, event_types):
    # Tæl hvor mange gange hver sikkerhedshændelse forekommer.
    overview = {}
    for event_type in event_types:
        overview[event_type] = 0

    for entry in entries:
        event_type = entry["security_event"]
        if event_type in overview:
            overview[event_type] += 1
    return overview


def format_report(linux_entries, b2b_entries, overview, total_lines, skipped_lines):
    # Byg den læsbare tekstrapport som en liste af linjer.
    report_lines = ["STRUKTUREREDE LINUX-SERVERLOGS", "=" * 32]
    for entry in linux_entries:
        report_lines.append(
            f"Kilde: {entry['source_file']} | {entry['timestamp']} | "
            f"Vært: {entry['host']} | Proces: {entry['process']} | "
            f"Proces-ID: {entry['process_id']} | Besked: {entry['message']}"
        )
        if entry["security_event"]:
            report_lines.append(f"  Sikkerhedshændelse: {entry['security_event']}")
        if entry["validation_errors"]:
            report_lines.append(
                f"  Valideringsfejl: {'; '.join(entry['validation_errors'])}"
            )

    report_lines.extend(["", "STRUKTUREREDE B2B-API-LOGS", "=" * 26])
    for entry in b2b_entries:
        fields = []
        for key, value in entry.items():
            if key not in ("security_event", "validation_errors"):
                fields.append(f"{key}: {value}")
        report_lines.append(" | ".join(fields))
        if entry["security_event"]:
            report_lines.append(f"  Sikkerhedshændelse: {entry['security_event']}")
        if entry["validation_errors"]:
            report_lines.append(
                f"  Valideringsfejl: {'; '.join(entry['validation_errors'])}"
            )

    report_lines.extend(["", "SIKKERHEDSOVERSIGT", "", "Linux-serverlog:"])
    for event_type, count in overview["linux_logs"].items():
        report_lines.append(f"  {event_type}: {count}")
    report_lines.extend(["", "B2B-API-log:"])
    for event_type, count in overview["b2b_logs"].items():
        report_lines.append(f"  {event_type}: {count}")

    processed_count = len(linux_entries) + len(b2b_entries)
    report_lines.append("")
    report_lines.append("BEHANDLINGSRESULTAT")
    report_lines.append(f"Loglinjer fundet: {total_lines}")
    report_lines.append(f"Registreringer behandlet: {processed_count}")
    report_lines.append(f"Linjer sprunget over: {skipped_lines}")
    return "\n".join(report_lines) + "\n"


def save_results(report, linux_entries, b2b_entries):
    # Gem rapporten som tekst og alle logregistreringer som CSV.
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    try:
        SAVED_REPORT_FILE.write_text(report, encoding="utf-8")
        with SAVED_CSV_FILE.open("w", encoding="utf-8-sig", newline="") as csv_file:
            writer = csv.DictWriter(csv_file, fieldnames=CSV_FIELDS)
            writer.writeheader()
            for entry in linux_entries:
                write_csv_row(writer, entry, "linux")
            for entry in b2b_entries:
                write_csv_row(writer, entry, "b2b")
    except OSError as error:
        raise OSError(f"Resultatet kunne ikke gemmes i {OUTPUT_DIR}: {error}") from error


def write_csv_row(writer, entry, log_type):
    # Skriv én logregistrering som en række i CSV-filen.
    row = {}
    for field in CSV_FIELDS:
        if field == "log_type":
            row[field] = log_type
        elif field == "validation_errors":
            row[field] = "; ".join(entry["validation_errors"])
        else:
            row[field] = entry.get(field, "")
    writer.writerow(row)


def main():
    # Kør programmets trin i rækkefølge.
    try:
        # Sørg for, at inputmappen findes, og læs loggene.
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        linux_entries, b2b_entries, total_lines, skipped_lines = load_log_files()

        # Tæl sikkerhedshændelser separat for hver logtype.
        overview = {
            "linux_logs": make_security_overview(linux_entries, LINUX_EVENT_TYPES),
            "b2b_logs": make_security_overview(b2b_entries, B2B_EVENT_TYPES),
        }

        # Byg og gem både en læsbar rapport og en CSV-fil.
        report = format_report(
            linux_entries, b2b_entries, overview, total_lines, skipped_lines
        )
        save_results(report, linux_entries, b2b_entries)
    except (OSError, ValueError) as error:
        print(f"Fejl: {error}", file=sys.stderr)
        return 1

    print(report)
    print(f"Læsbar rapport gemt i: {SAVED_REPORT_FILE}")
    print(f"Strukturerede data gemt i: {SAVED_CSV_FILE}")
    return 0


if __name__ == "__main__":  # Kør kun dette, når filen startes direkte.
    raise SystemExit(main())  # Start programmet, og afslut med dets statuskode.
