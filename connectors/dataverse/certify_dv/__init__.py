"""certify-dv: the Dataverse side of the replication-certificate archive (King, Xu and Yang,
*Replication Certification at Publication*, Appendix B).

The service sits between three parties:

* the author's program (`certify`, package `author_program`), which speaks the archive's
  interface to this service exactly as it would to the archive on its own;
* the archive service (package `archive_service`), which runs inside this process: seeds,
  receipts, the ledger, the witness, the publication line, the public reads;
* a Dataverse installation, where the packed replication file and the Replication Certificate
  fields live, and which asks this service at publish time whether the files in the version are
  the certified ones, and tells it afterwards that the version was published.
"""

__version__ = "0.2.0"
