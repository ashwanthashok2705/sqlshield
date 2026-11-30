"""DBMS-Specific SQL Injection Detection Rules.

Detects proprietary extensions, administrative procedures, and dangerous built-ins
specific to MySQL, Microsoft SQL Server, Oracle, and PostgreSQL.
"""

import re
from typing import Any, Dict, List, Optional

from ml.src.rules.evidence_extractor import EvidenceExtractor
from ml.src.rules.rule_base import BaseRule, RuleCategory, RuleMatch, Severity


class MySQLSpecificRule(BaseRule):
    """Detects MySQL-specific injection and exploitation constructs.
    
    Identifies version-specific executable comments (/*!50000 ... */), file reading/writing
    routines (LOAD_FILE, INTO OUTFILE, INTO DUMPFILE), and schema fingerprinting.
    """

    rule_id = "RULE-SQLI-008"
    rule_name = "MySQL Specific Injection Primitives"
    category = RuleCategory.DBMS_SPECIFIC
    severity = Severity.CRITICAL
    confidence = 0.95
    description = (
        "Detects MySQL-specific features including executable comments (/*!50000...*/), "
        "LOAD_FILE(), and filesystem export clauses (INTO OUTFILE / DUMPFILE)."
    )
    dbms_scope = ["MYSQL"]

    # MySQL version-specific executable comments: /*!50000 ... */ or /*! ... */
    _MYSQL_VERSION_COMMENT = re.compile(r"/\*!\d{0,5}\s*.*?\*/", re.DOTALL)
    # MySQL file system access: LOAD_FILE(...)
    _MYSQL_LOAD_FILE = re.compile(r"(?i)\bLOAD_FILE\s*\(")
    # MySQL file write: INTO OUTFILE or INTO DUMPFILE
    _MYSQL_OUTFILE = re.compile(r"(?i)\bINTO\s+(?:OUTFILE|DUMPFILE)\s+['\"]")

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        # 1. Version comment check (must check raw_text because normalizer strips comments)
        m_ver = self._MYSQL_VERSION_COMMENT.search(raw_text)
        if m_ver:
            snippet = m_ver.group(0)
            start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)
            matches.append(
                self.create_match(
                    matched_pattern="MySQL executable version comment (/*!50000... */)",
                    evidence_summary=f"Found MySQL executable comment '{snippet}' in raw input.",
                    start_offset=start_off,
                    end_offset=end_off,
                    matched_text=snippet,
                    recommendation="Filter or normalize MySQL executable comments before SQL processing.",
                )
            )
            return matches

        # 2. File read / write checks
        for text in [raw_text, normalized_text]:
            for pattern, pat_desc in [
                (self._MYSQL_LOAD_FILE, "MySQL LOAD_FILE() filesystem read function"),
                (self._MYSQL_OUTFILE, "MySQL INTO OUTFILE/DUMPFILE filesystem write clause"),
            ]:
                m = pattern.search(text)
                if m:
                    snippet = m.group(0)
                    start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)
                    matches.append(
                        self.create_match(
                            matched_pattern=pat_desc,
                            evidence_summary=f"Found MySQL filesystem primitive '{snippet}'.",
                            start_offset=start_off,
                            end_offset=end_off,
                            matched_text=snippet,
                            recommendation="Revoke FILE privilege from the database service account.",
                        )
                    )
                    return matches

        return matches


class MSSQLSpecificRule(BaseRule):
    """Detects Microsoft SQL Server-specific injection and procedure calls.
    
    Identifies xp_cmdshell command execution, dynamic SQL execution via sp_executesql,
    and distributed ad-hoc query functions (OPENROWSET, OPENDATASOURCE).
    """

    rule_id = "RULE-SQLI-009"
    rule_name = "Microsoft SQL Server Specific Primitives"
    category = RuleCategory.DBMS_SPECIFIC
    severity = Severity.CRITICAL
    confidence = 0.95
    description = (
        "Detects Microsoft SQL Server system procedures (xp_cmdshell, sp_executesql) "
        "and ad-hoc data connectors (OPENROWSET, OPENDATASOURCE)."
    )
    dbms_scope = ["MSSQL"]

    _MSSQL_PROCEDURES = re.compile(
        r"(?i)\b(?:xp_cmdshell|sp_executesql|sp_makewebtask|xp_dirtree|OPENROWSET|OPENDATASOURCE)\b"
    )

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        for text in [raw_text, normalized_text]:
            m = self._MSSQL_PROCEDURES.search(text)
            if m:
                snippet = m.group(0)
                start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)
                matches.append(
                    self.create_match(
                        matched_pattern=f"MSSQL system procedure / connector: {snippet}",
                        evidence_summary=f"Detected high-risk MSSQL procedure reference '{snippet}'.",
                        start_offset=start_off,
                        end_offset=end_off,
                        matched_text=snippet,
                        recommendation="Disable xp_cmdshell and restrict execute permissions on master procedures.",
                    )
                )
                return matches

        return matches


class OracleSpecificRule(BaseRule):
    """Detects Oracle-specific network and extraction primitives.
    
    Identifies UTL_HTTP requests, UTL_FILE access, and DBMS_PIPE delay calls.
    """

    rule_id = "RULE-SQLI-010"
    rule_name = "Oracle Specific Injection Primitives"
    category = RuleCategory.DBMS_SPECIFIC
    severity = Severity.CRITICAL
    confidence = 0.92
    description = (
        "Detects Oracle proprietary packages (UTL_HTTP, UTL_FILE, DBMS_PIPE.RECEIVE_MESSAGE) "
        "used for out-of-band exfiltration and time delays."
    )
    dbms_scope = ["ORACLE"]

    _ORACLE_PACKAGES = re.compile(
        r"(?i)\b(?:UTL_HTTP\.REQUEST|UTL_FILE|DBMS_PIPE\.RECEIVE_MESSAGE|CTXSYS\.DRITHSX)\b"
    )

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        for text in [raw_text, normalized_text]:
            m = self._ORACLE_PACKAGES.search(text)
            if m:
                snippet = m.group(0)
                start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)
                matches.append(
                    self.create_match(
                        matched_pattern=f"Oracle proprietary package: {snippet}",
                        evidence_summary=f"Detected Oracle exfiltration/delay package call '{snippet}'.",
                        start_offset=start_off,
                        end_offset=end_off,
                        matched_text=snippet,
                        recommendation="Revoke public EXECUTE privileges on UTL_HTTP, UTL_FILE, and DBMS_PIPE.",
                    )
                )
                return matches

        return matches


class PostgreSQLSpecificRule(BaseRule):
    """Detects PostgreSQL-specific system functions and execution constructs.
    
    Identifies COPY FROM PROGRAM command execution, pg_read_file, and lo_import primitives.
    """

    rule_id = "RULE-SQLI-011"
    rule_name = "PostgreSQL Specific Execution Primitives"
    category = RuleCategory.DBMS_SPECIFIC
    severity = Severity.CRITICAL
    confidence = 0.92
    description = (
        "Detects PostgreSQL-specific execution primitives (COPY ... FROM PROGRAM, "
        "pg_read_file, lo_import) used for command execution or filesystem exfiltration."
    )
    dbms_scope = ["POSTGRESQL"]

    _POSTGRES_PRIMITIVES = re.compile(
        r"(?i)(?:\bCOPY\s+[\w\.]+\s+FROM\s+PROGRAM\b|\bpg_read_file\s*\(|\blo_import\s*\()"
    )

    def evaluate(
        self,
        raw_text: str,
        normalized_text: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[RuleMatch]:
        matches: List[RuleMatch] = []

        for text in [raw_text, normalized_text]:
            m = self._POSTGRES_PRIMITIVES.search(text)
            if m:
                snippet = m.group(0)
                start_off, end_off = EvidenceExtractor.locate_span(snippet, raw_text)
                matches.append(
                    self.create_match(
                        matched_pattern=f"PostgreSQL execution primitive: {snippet}",
                        evidence_summary=f"Detected PostgreSQL system execution primitive '{snippet}'.",
                        start_offset=start_off,
                        end_offset=end_off,
                        matched_text=snippet,
                        recommendation="Revoke pg_execute_server_program role and restrict filesystem access.",
                    )
                )
                return matches

        return matches
