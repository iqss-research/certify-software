"""The signed objects as data, with validation and construction (paper 3.1, 3.3, Appendix B and C;
Figure 3; schema-v1/fields/*.json).

One module per object: the receipt D, the witness W, the signed ledger head, the ledger entry
E_i, the key-log entry K, the ledger snapshot, the renewal statement (kind R), and the certificate rho with its step records.
`pieces.py` holds the small records several of them share; `validation.py` the field checks.

The key names follow the schema's fields/ folder, received from the paper's authors on
21 September 2026. Each object has one `build` that writes its keys down, so a spelling lives in
one place, and one `from_mapping` that validates. Where the schema gives descriptions rather than
literal keys (the step record's manifest root and transcript hash, the archive identity's
collapsed key id) the spelling chosen is the one `build` writes, noted in docs/schema-v1/fields/. A validated object keeps the
mapping it was read from, so enc() of the mapping is exactly what was (or will be) signed.
"""

from .certificate import CERTIFICATE_FIELDS, STEP_FIELDS, Certificate, validate_step_record, written_files_as_mapping
from .custody import CUSTODY_FIELDS, CustodyStatement, custody_finding
from .entry import LedgerEntry
from .head import HEAD_FIELDS, LedgerHead
from .keylog import KEYLOG_FIELDS, KeyLogEntry, recognized_build, recognized_custodian
from .pieces import Pulse, SignedStatement, ToolBuild, archive_identity, protocol_context
from .receipt import RECEIPT_FIELDS, Receipt
from .renewal import OBJECT_KINDS, RENEWAL_FIELDS, RenewalStatement, validate_object_entry
from .snapshot import SNAPSHOT_FIELDS, LedgerSnapshot
from .validation import ValidationError
from .witness import WITNESS_FIELDS, Witness

__all__ = [
    "CERTIFICATE_FIELDS", "CUSTODY_FIELDS", "Certificate", "CustodyStatement", "HEAD_FIELDS", "KEYLOG_FIELDS", "KeyLogEntry", "LedgerEntry", "LedgerHead", "LedgerSnapshot", "OBJECT_KINDS", "Pulse", "RECEIPT_FIELDS", "RENEWAL_FIELDS", "Receipt", "RenewalStatement", "SNAPSHOT_FIELDS", "STEP_FIELDS", "SignedStatement", "ToolBuild", "ValidationError", "WITNESS_FIELDS", "Witness", "archive_identity", "custody_finding", "protocol_context", "recognized_build", "recognized_custodian", "validate_object_entry", "validate_step_record", "written_files_as_mapping",
]
