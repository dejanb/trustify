//! A distribution's OSV remediation records, for the CVE-centric package pages.
//!
//! An OSV record without a CVE alias that names the CVEs it addresses in `upstream` is a
//! distribution's remediation record: it states that the build its `fixed` event names
//! carries the fixes for those CVEs. Ingestion stores that statement as an exact `fixed`
//! status under the record's own ID, and `advisory_vulnerability_upstream` carries the CVEs
//! it addresses.
//!
//! When a package version *is* the build such a record names as fixed, the CVE rows shown
//! for that package are noise: the package's own supplier states the fix is in. The read
//! paths use this module to drop those rows — and the record's own row, which is
//! remediation data, not a vulnerability. A statement matches the exact remediated build
//! only, so no other vendor's build is involved, and nothing is assumed about later builds
//! of the same base being cumulative.

use std::collections::{BTreeMap, BTreeSet};

use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use trustify_entity::advisory_vulnerability_upstream;
use uuid::Uuid;

use crate::Error;

/// The remediation statements that matched a package version, with the CVEs their records
/// address.
///
/// Statements are keyed by `(advisory, record)` — the pair a `purl_status` row is stored
/// under — because that is also the key of the row that carries the statement. Only
/// records addressing at least one CVE are statements: a record naming no CVE cannot
/// attribute its fix to anything, so its rows are left alone.
#[derive(Debug, Default)]
pub(crate) struct Remediations {
    statements: BTreeMap<(Uuid, String), BTreeSet<String>>,
}

impl Remediations {
    /// Load the CVEs the given statements address.
    ///
    /// The statements are the `(advisory, record)` pairs of `fixed` statuses from records
    /// stored under their own ID, already matched to a package version, as collected by the
    /// caller.
    pub(crate) async fn load<C: ConnectionTrait>(
        statements: impl IntoIterator<Item = (Uuid, String)>,
        tx: &C,
    ) -> Result<Self, Error> {
        let mut map = statements
            .into_iter()
            .map(|key| (key, BTreeSet::new()))
            .collect::<BTreeMap<_, _>>();

        let advisory_ids = map
            .keys()
            .map(|(advisory, _)| *advisory)
            .collect::<Vec<_>>();
        if advisory_ids.is_empty() {
            return Ok(Self { statements: map });
        }

        // The report path resolves the same relation; only `CVE-` prefixed IDs name the
        // vulnerabilities a record addresses, everything else is a reference.
        for link in advisory_vulnerability_upstream::Entity::find()
            .filter(advisory_vulnerability_upstream::Column::AdvisoryId.is_in(advisory_ids))
            .all(tx)
            .await?
        {
            if link.upstream_id.starts_with("CVE-")
                && let Some(cves) = map.get_mut(&(link.advisory_id, link.vulnerability_id))
            {
                cves.insert(link.upstream_id);
            }
        }

        // A record addressing no CVE is not a statement: there is nothing to attribute.
        map.retain(|_, cves| !cves.is_empty());

        Ok(Self { statements: map })
    }

    /// Whether this row is one of the statements itself: the distribution record's own
    /// row, which is remediation data rather than a vulnerability.
    pub(crate) fn is_statement(&self, advisory: Uuid, vulnerability: &str) -> bool {
        self.statements
            .contains_key(&(advisory, vulnerability.to_string()))
    }

    /// Whether a statement names this vulnerability as addressed for the matched package
    /// version.
    pub(crate) fn is_remediated(&self, vulnerability: &str) -> bool {
        self.statements
            .values()
            .any(|cves| cves.contains(vulnerability))
    }
}
