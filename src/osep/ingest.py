from __future__ import annotations
import csv, io, json
from .audit import audit
from .evidence_store import EvidenceStore
from .models import ImportRecord, Provenance
from .security import redact, safe_filename, sha256_hex
from .services import ServiceError, add_finding_claim

class ImportError_(ServiceError): pass

def _check_depth(obj, max_depth, depth=0):
    if depth > max_depth: raise ImportError_(f"Input nesting exceeds limit of {max_depth}")
    if isinstance(obj, dict):
        for v in obj.values(): _check_depth(v, max_depth, depth + 1)
    elif isinstance(obj, list):
        for v in obj: _check_depth(v, max_depth, depth + 1)

def _loads(data: bytes, settings):
    try: text = data.decode("utf-8")
    except UnicodeDecodeError: raise ImportError_("File is not valid UTF-8 text")
    try: obj = json.loads(text)
    except json.JSONDecodeError as e: raise ImportError_(f"Invalid JSON: {e.msg} at line {e.lineno} column {e.colno}")
    except RecursionError: raise ImportError_("JSON nesting too deep")
    _check_depth(obj, settings.max_nesting_depth)
    return obj

def _item(title, **kw):
    base = dict(title=str(title or "Untitled finding")[:500], description="", severity="unknown",
                confidence="unknown", asset_url="", rule_id="", cwe="", remediation="",
                evidence_text="", tool="", tool_version="")
    base.update({k: ("" if v is None else str(v)) for k, v in kw.items() if k in base})
    return base

def parse_generic_json(data, settings):
    obj = _loads(data, settings)
    if isinstance(obj, list) and len(obj) > settings.max_import_records:
        raise ImportError_(f"Too many records: {len(obj)} (limit {settings.max_import_records})")
    records = obj if isinstance(obj, list) else obj.get("findings") or obj.get("results") or [obj]
    if not isinstance(records, list): raise ImportError_("JSON must be a list or contain findings/results list")
    items = []
    for r in records:
        if not isinstance(r, dict): raise ImportError_("Each JSON finding must be an object")
        items.append(_item(r.get("title") or r.get("name") or r.get("rule_id"),
                           description=r.get("description") or r.get("detail") or "",
                           severity=r.get("severity"), confidence=r.get("confidence"),
                           asset_url=r.get("asset_url") or r.get("url") or r.get("asset") or "",
                           rule_id=r.get("rule_id") or r.get("id") or "", cwe=r.get("cwe") or "",
                           remediation=r.get("remediation") or r.get("fix") or "",
                           evidence_text=r.get("evidence") or "",
                           tool=r.get("tool") or "generic-json", tool_version=r.get("tool_version") or ""))
    return items, "generic-json", ""

def parse_jsonl(data, settings):
    try: text = data.decode("utf-8")
    except UnicodeDecodeError: raise ImportError_("File is not valid UTF-8 text")
    items = []
    lines = text.splitlines()
    if len(lines) > settings.max_import_records:
        raise ImportError_(f"Too many records: {len(lines)} (limit {settings.max_import_records})")
    for i, line in enumerate(lines, 1):
        if not line.strip(): continue
        try: r = json.loads(line)
        except json.JSONDecodeError as e: raise ImportError_(f"Invalid JSONL at line {i}: {e.msg}")
        except RecursionError: raise ImportError_(f"JSONL nesting too deep at line {i}")
        _check_depth(r, settings.max_nesting_depth)
        if not isinstance(r, dict): raise ImportError_(f"JSONL line {i} is not an object")
        items.append(r)
    return items, text

def parse_generic_jsonl(data, settings):
    records, _ = parse_jsonl(data, settings)
    items = [_item(r.get("title") or r.get("name") or r.get("rule_id"),
                   description=r.get("description") or "", severity=r.get("severity"),
                   confidence=r.get("confidence"), asset_url=r.get("asset_url") or r.get("url") or "",
                   rule_id=r.get("rule_id") or r.get("id") or "", cwe=r.get("cwe") or "",
                   remediation=r.get("remediation") or "", evidence_text=r.get("evidence") or "",
                   tool=r.get("tool") or "generic-jsonl", tool_version=r.get("tool_version") or "")
             for r in records]
    return items, "generic-jsonl", ""

def parse_sarif(data, settings):
    obj = _loads(data, settings)
    if not isinstance(obj, dict) or "runs" not in obj:
        raise ImportError_("SARIF file must contain a top-level 'runs' array")
    items = []; tool_name = ""; tool_version = ""
    for run in obj.get("runs") or []:
        if not isinstance(run, dict): raise ImportError_("SARIF run entry is not an object")
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool_name = driver.get("name") or "sarif"; tool_version = driver.get("version") or driver.get("semanticVersion") or ""
        rules = {r.get("id"): r for r in driver.get("rules") or [] if isinstance(r, dict)}
        for res in run.get("results") or []:
            if not isinstance(res, dict): raise ImportError_("SARIF result entry is not an object")
            rule = rules.get(res.get("ruleId")) or {}
            level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            sev = {"error": "high", "warning": "medium", "note": "low", "none": "info"}.get(level, "unknown")
            loc = ""
            locs = res.get("locations") or []
            if locs:
                phys = (locs[0].get("physicalLocation") or {})
                loc = ((phys.get("artifactLocation") or {}).get("uri") or "")
            msg = (res.get("message") or {}).get("text") or ""
            items.append(_item((rule.get("shortDescription") or {}).get("text") or res.get("ruleId") or "SARIF result",
                               description=msg, severity=sev, confidence="unknown",
                               asset_url=loc if loc.startswith(("http://", "https://")) else "",
                               rule_id=res.get("ruleId") or "", evidence_text=msg,
                               tool=tool_name, tool_version=tool_version))
    return items, tool_name, tool_version

def parse_csv(data, settings):
    try: text = data.decode("utf-8-sig")
    except UnicodeDecodeError: raise ImportError_("File is not valid UTF-8 text")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames: raise ImportError_("CSV file has no header row")
    fields = {f.strip().lower(): f for f in reader.fieldnames if f}
    if not any(k in fields for k in ("title", "name", "finding")):
        raise ImportError_("CSV must have a title/name/finding column")
    def get(row, *names):
        for n in names:
            if n in fields and row.get(fields[n]): return row[fields[n]]
        return ""
    items = []
    try:
        rows = list(reader)
    except csv.Error as e:
        raise ImportError_(f"Invalid CSV: {e}")
    if len(rows) > settings.max_import_records:
        raise ImportError_(f"Too many records: {len(rows)} (limit {settings.max_import_records})")
    for row in rows:
        items.append(_item(get(row, "title", "name", "finding"),
                           description=get(row, "description", "detail"), severity=get(row, "severity"),
                           confidence=get(row, "confidence"), asset_url=get(row, "asset_url", "url", "asset"),
                           rule_id=get(row, "rule_id", "id"), cwe=get(row, "cwe"),
                           remediation=get(row, "remediation", "fix"), evidence_text=get(row, "evidence"),
                           tool=get(row, "tool") or "csv-import", tool_version=get(row, "tool_version")))
    return items, "csv-import", ""

def parse_zap_json(data, settings):
    """ZAP JSON report import adapter (import-only; ZAP execution disabled in V1)."""
    obj = _loads(data, settings)
    sites = obj.get("site") if isinstance(obj, dict) else None
    if sites is None: raise ImportError_("Not a ZAP JSON report: missing top-level 'site'")
    if isinstance(sites, dict): sites = [sites]
    version = str(obj.get("@version") or "")
    risk_map = {"3": "high", "2": "medium", "1": "low", "0": "info",
                "high": "high", "medium": "medium", "low": "low", "informational": "info"}
    items = []
    for site in sites:
        if not isinstance(site, dict): raise ImportError_("ZAP site entry is not an object")
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict): raise ImportError_("ZAP alert entry is not an object")
            instances = alert.get("instances") or [{}]
            for inst in instances:
                items.append(_item(alert.get("name") or alert.get("alert") or "ZAP alert",
                                   description=alert.get("desc") or alert.get("description") or "",
                                   severity=risk_map.get(str(alert.get("riskcode") or alert.get("risk") or "").lower(), "unknown"),
                                   confidence={"3": "high", "2": "medium", "1": "low"}.get(str(alert.get("confidence") or ""), "unknown"),
                                   asset_url=inst.get("uri") or site.get("@name") or "",
                                   rule_id=str(alert.get("pluginid") or alert.get("alertRef") or ""),
                                   cwe=str(alert.get("cweid") or ""), remediation=alert.get("solution") or "",
                                   evidence_text=inst.get("evidence") or "", tool="OWASP ZAP", tool_version=version))
    return items, "OWASP ZAP", version

def parse_nuclei_jsonl(data, settings):
    """Nuclei JSONL report import adapter (import-only; Nuclei execution disabled in V1)."""
    records, _ = parse_jsonl(data, settings)
    items = []
    for r in records:
        info = r.get("info") or {}
        if not isinstance(info, dict): raise ImportError_("Nuclei info field is not an object")
        items.append(_item(info.get("name") or r.get("template-id") or "Nuclei finding",
                           description=info.get("description") or "", severity=info.get("severity"),
                           confidence="unknown",
                           asset_url=r.get("matched-at") or r.get("host") or "",
                           rule_id=r.get("template-id") or "",
                           cwe=str(((info.get("classification") or {}).get("cwe-id") or [""])[0]
                                   if isinstance((info.get("classification") or {}).get("cwe-id"), list)
                                   else (info.get("classification") or {}).get("cwe-id") or ""),
                           remediation=info.get("remediation") or "",
                           evidence_text=r.get("extracted-results") and json.dumps(r.get("extracted-results")) or r.get("curl-command") or "",
                           tool="Nuclei", tool_version=str(r.get("template-version") or "")))
    return items, "Nuclei", ""

PARSERS = {"json": parse_generic_json, "jsonl": parse_generic_jsonl, "sarif": parse_sarif,
           "csv": parse_csv, "zap": parse_zap_json, "nuclei": parse_nuclei_jsonl}

def detect_format(filename, data):
    name = (filename or "").lower()
    if name.endswith(".sarif"): return "sarif"
    if name.endswith(".csv"): return "csv"
    if name.endswith(".jsonl") or name.endswith(".ndjson"):
        # Nuclei JSONL records carry template-id; check first record.
        first = data.splitlines()[0] if data.splitlines() else b""
        return "nuclei" if b"template-id" in first else "jsonl"
    if name.endswith(".json"):
        head = data[:4096]
        if b'"runs"' in head and b'"$schema"' in head or b"sarif" in head.lower(): return "sarif"
        if b'"site"' in head and (b"alerts" in data[:65536]): return "zap"
        return "json"
    raise ImportError_("Cannot detect format from filename; use .json, .jsonl, .sarif, or .csv")

def import_report(session, settings, assessment_id, filename, data: bytes,
                  fmt=None, actor="operator"):
    """Import untrusted report bytes. Original artefact preserved by hash;
    claims become Unverified findings. Instructions inside files are data."""
    if len(data) > settings.max_import_bytes:
        raise ImportError_(f"File too large: {len(data)} bytes (limit {settings.max_import_bytes})")
    if not data.strip(): raise ImportError_("File is empty")
    from .models import Assessment
    if session.get(Assessment, assessment_id) is None:
        raise ImportError_("Assessment not found")
    fmt = (fmt or detect_format(filename, data)).lower()
    if fmt not in PARSERS: raise ImportError_(f"Unsupported import format: {fmt}")
    items, tool, tool_version = PARSERS[fmt](data, settings)
    if len(items) > settings.max_import_records:
        raise ImportError_(f"Too many records: {len(items)} (limit {settings.max_import_records})")
    store = EvidenceStore(settings.evidence_dir)
    digest = store.put(data)
    assert digest == sha256_hex(data)
    prov = Provenance(assessment_id=assessment_id, source_type="import", tool=tool,
                      tool_version=tool_version, artefact_sha256=digest, actor=actor,
                      detail=f"format={fmt} filename={safe_filename(filename)} records={len(items)}")
    session.add(prov); session.flush()
    created = duplicates = conflicts = 0
    for it in items:
        finding, was_created, conflict, obs, ev = add_finding_claim(
            session, assessment_id, it["title"], description=it["description"],
            severity=it["severity"], confidence=it["confidence"], asset_url=it["asset_url"],
            rule_id=it["rule_id"], cwe=it["cwe"], remediation=it["remediation"],
            provenance=prov, evidence_text=it["evidence_text"] or it["description"],
            evidence_title=f"Imported claim from {tool}", actor=actor)
        created += int(was_created); duplicates += int(not was_created); conflicts += int(conflict)
    rec = ImportRecord(assessment_id=assessment_id, filename=safe_filename(filename), format=fmt,
                       artefact_sha256=digest, record_count=len(items), tool=tool, tool_version=tool_version)
    session.add(rec); session.flush()
    audit(session, "report.imported",
          f"format={fmt} file={safe_filename(filename)} sha256={digest} records={len(items)} "
          f"created={created} duplicates={duplicates} conflicts={conflicts}",
          actor=actor, assessment_id=assessment_id)
    session.commit()
    return {"import_id": rec.id, "format": fmt, "sha256": digest, "records": len(items),
            "created": created, "duplicates": duplicates, "conflicts": conflicts,
            "tool": tool, "tool_version": tool_version}
