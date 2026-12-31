//! What the session store does to the pipeline, and what `--no-store` must not.
//!
//! Two halves, and the second is the reason the first is allowed to exist.
//!
//! - **The payoff.** A second conversion hop used to ask the session the user
//!   named rather than the best source for its target, so `codex → claude →
//!   codex` came back with none of the original reasoning capsules while the
//!   bytes that replay perfectly never left the Codex session directory. These
//!   tests run that chain through `ConversionPipeline` and count what arrives.
//! - **The escape hatch.** `--no-store` is `store: None`, and it has to mean
//!   *exactly* what the pipeline did before the store existed: read what I named,
//!   write where I said, record nothing. Pinned three ways below — no store
//!   directory appears, the result carries no selection, and the bytes written
//!   are identical to a store-backed run's.
//!
//! Every store here lives in a fresh `tempfile` root and every provider session
//! root is redirected into one. Nothing writes to a real session directory, and
//! the checked-in fixtures are only ever read.

mod test_env;

use std::path::{Path, PathBuf};

use berth::discovery::ProviderRegistry;
use berth::ir::Fidelity;
use berth::pipeline::{ConversionPipeline, ConversionResult, ConvertOptions};
use berth::store::{OriginPolicy, SessionKey, Store};

static ENV: test_env::EnvLock = test_env::EnvLock;

struct EnvGuard {
    key: &'static str,
    original: Option<String>,
}

impl EnvGuard {
    fn set(key: &'static str, value: &Path) -> Self {
        let original = std::env::var(key).ok();
        // SAFETY: guarded by `test_env::EnvLock` for the lifetime of the test.
        unsafe { std::env::set_var(key, value) };
        Self { key, original }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match &self.original {
            Some(value) => unsafe { std::env::set_var(self.key, value) },
            None => unsafe { std::env::remove_var(self.key) },
        }
    }
}

/// Both structured providers' session roots pointed into `tmp`.
///
/// Returned rather than dropped on the spot: the guards restore the environment
/// when they go out of scope, so they have to outlive the conversion.
fn redirect(tmp: &Path) -> Vec<EnvGuard> {
    vec![
        EnvGuard::set("CLAUDE_HOME", &tmp.join("claude")),
        EnvGuard::set("CODEX_HOME", &tmp.join("codex")),
    ]
}

fn fixture(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(relative)
}

/// The Codex fixture that carries sealed material, which is the only kind of
/// session the second hop can lose anything interesting on.
const CODEX_WITH_CAPSULES: &str = "real_world/codex_real_world_sanitized.jsonl";

fn pipeline(store: Option<Store>) -> ConversionPipeline {
    ConversionPipeline {
        registry: ProviderRegistry::default_registry(),
        store,
    }
}

/// Convert `path` into `target_alias`, naming the file directly.
///
/// The source hint is the path so that no discovery is involved: the point of
/// these tests is what the *store* chooses, and a discovery miss would look like
/// a selection failure.
///
/// `ConvertOptions::default()` is an unlimited budget, for the reason
/// `conformance::second_hop` documents: this measures the conversion chain and
/// not the budget policy, and a budget that legitimately trims the oldest turns
/// would take capsules with it.
fn convert(
    pipeline: &ConversionPipeline,
    target_alias: &str,
    path: &Path,
) -> anyhow::Result<ConversionResult> {
    let named = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_string())
        .unwrap_or_default();
    pipeline.convert(
        target_alias,
        &named,
        ConvertOptions {
            source_hint: Some(path.display().to_string()),
            ..ConvertOptions::default()
        },
    )
}

/// Capsules on the events the model would be shown, read back off disk.
fn capsules_in(provider_slug: &str, path: &Path) -> usize {
    let registry = ProviderRegistry::default_registry();
    let provider = registry
        .find_by_slug(provider_slug)
        .unwrap_or_else(|| panic!("no provider '{provider_slug}'"));
    let ir = provider
        .read_session_ir(path)
        .unwrap_or_else(|error| {
            panic!(
                "{} could not read {}: {error}",
                provider_slug,
                path.display()
            )
        })
        .unwrap_or_else(|| panic!("{provider_slug} has no structured reader"));
    ir.model_visible()
        .iter()
        .map(|event| event.capsules.len())
        .sum()
}

/// The session a result actually delivers.
///
/// The file that was written — or, when the chosen source was already in the
/// target's format and so needed no conversion at all, the file the resume
/// command points back at. Both are "the session the user ends up in".
fn delivered(result: &ConversionResult) -> PathBuf {
    result
        .written
        .as_ref()
        .and_then(|written| written.paths.first())
        .cloned()
        .or_else(|| {
            result
                .source
                .as_ref()
                .and_then(|selection| selection.chosen())
                .map(|chosen| chosen.path.clone())
        })
        .expect("a successful conversion delivers a session")
}

// ---------------------------------------------------------------------------
// The payoff
// ---------------------------------------------------------------------------

/// `codex → claude → codex`: the store reads the origin the first hop could not
/// carry, and says what the named session would have cost.
#[test]
fn the_second_hop_reads_the_origin_the_first_hop_could_not_carry() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let _redirect = redirect(tmp.path());

    let origin = fixture(CODEX_WITH_CAPSULES);
    let origin_capsules = capsules_in("codex", &origin);
    assert!(
        origin_capsules > 0,
        "the fixture must carry sealed material or there is nothing for the second hop to lose"
    );

    let stored = pipeline(Some(
        Store::open_at(tmp.path().join("store")).expect("open store"),
    ));

    // Hop one, out of Codex. Everything sealed to openai is correctly refused.
    let first = convert(&stored, "cc", &origin).expect("codex -> claude");
    let intermediate = delivered(&first);
    assert_eq!(
        capsules_in("claude-code", &intermediate),
        0,
        "no openai capsule may cross into an anthropic session"
    );

    // Hop two, back into Codex, naming the Claude session — the file a user who
    // had been working in Claude Code would name.
    let second = convert(&stored, "cod", &intermediate).expect("claude -> codex");
    let selection = second
        .source
        .as_ref()
        .expect("a store-backed conversion reports its source");
    assert!(
        selection.overrode(),
        "the store had a strictly better source and read the named session anyway: {}",
        selection.line()
    );
    let chosen = selection.chosen().expect("a chosen source");
    assert_eq!(
        chosen.key,
        SessionKey::new("codex", &first.canonical_session.session_id)
    );
    assert_eq!(
        capsules_in("codex", &delivered(&second)),
        origin_capsules,
        "the second hop must arrive with every capsule the origin still holds"
    );

    // The counterfactual is part of the result, not a log line.
    let line = selection.line();
    assert!(
        line.starts_with("source: codex ") && line.contains("(origin;"),
        "got {line}"
    );
    assert!(
        line.contains("you named claude-code")
            && line.contains(&format!("cost {origin_capsules} capsules")),
        "got {line}"
    );
}

// ---------------------------------------------------------------------------
// The four rows of the growth table
// ---------------------------------------------------------------------------

/// A conversation as a fresh store sees it, with both files writable.
///
/// The Codex origin is a *copy* of the fixture in `tmp`, not the fixture itself,
/// so a row that needs the origin to have advanced can append to it. The repo's
/// fixtures are only ever read.
struct Chain {
    tmp: tempfile::TempDir,
    _redirect: Vec<EnvGuard>,
    stored: ConversionPipeline,
    origin: PathBuf,
    intermediate: PathBuf,
    origin_capsules: usize,
}

const MARKER: &str = "TWO-HOURS-OF-WORK-IN-CLAUDE";

fn chain() -> Chain {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let redirect = redirect(tmp.path());

    let origin = tmp.path().join("rollout.jsonl");
    std::fs::copy(fixture(CODEX_WITH_CAPSULES), &origin).expect("copy the fixture");
    let origin_capsules = capsules_in("codex", &origin);
    assert!(
        origin_capsules > 0,
        "the fixture must carry sealed material"
    );

    let stored = pipeline(Some(
        Store::open_at(tmp.path().join("store")).expect("open store"),
    ));
    let first = convert(&stored, "cc", &origin).expect("codex -> claude");
    let intermediate = delivered(&first);
    assert_eq!(
        capsules_in("claude-code", &intermediate),
        0,
        "no openai capsule may cross into an anthropic session"
    );

    Chain {
        tmp,
        _redirect: redirect,
        stored,
        origin,
        intermediate,
        origin_capsules,
    }
}

/// Two hours of work in the intermediate, as the append-only log records it.
fn work_in(path: &Path, provider: &str, turns: usize) -> u64 {
    berth::conformance::append_turns(path, provider, MARKER, turns)
        .unwrap_or_else(|error| panic!("append to {}: {error}", path.display()))
}

fn holds_the_work(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
        .contains(MARKER)
}

/// **Row 3 of the table.** The user worked in the derivative for two hours, so
/// the derivative must win — and the capsule cost of that has to be stated.
///
/// This is the defect the corrected design exists for. Ranking capsules above
/// growth returns the Codex origin here, writes nothing, and hands back the file
/// the user already had: the fifty appended turns are simply gone, and the output
/// line reads like a win.
#[test]
fn the_work_the_user_did_in_the_derivative_outranks_the_origin_s_capsules() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let chain = chain();

    let added = work_in(&chain.intermediate, "claude-code", 25);
    assert!(added > 0, "the append added no bytes");
    assert!(holds_the_work(&chain.intermediate));

    let second = convert(&chain.stored, "cod", &chain.intermediate).expect("claude -> codex");
    let delivered = delivered(&second);
    let selection = second.source.as_ref().expect("a store-backed selection");

    assert!(
        holds_the_work(&delivered),
        "the store delivered {} for a Codex target and the two hours of work appended to \
         {} are not in it. It chose {}, which is older-but-richer: {}",
        delivered.display(),
        chain.intermediate.display(),
        selection
            .chosen()
            .map(|chosen| chosen.key.to_string())
            .unwrap_or_default(),
        selection.line()
    );
    assert_eq!(
        selection.chosen().expect("a chosen source").key,
        SessionKey::new("claude-code", chain.intermediate_id()),
        "the incarnation that holds content nothing else has must be the source"
    );
    // What that costs is stated, in the direction it is actually paid.
    let line = selection.line();
    assert!(
        line.contains("gives up") && line.contains(&format!("{} capsules", chain.origin_capsules)),
        "the capsule cost of keeping the newer work must be reported: {line}"
    );
}

/// **Row 1 of the table.** Nothing appended anywhere: the origin still wins,
/// because at the moment of derivation the derivative is a lossy projection of it
/// and so holds nothing it lacks.
#[test]
fn with_nothing_appended_the_origin_still_wins() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let chain = chain();

    let second = convert(&chain.stored, "cod", &chain.intermediate).expect("claude -> codex");
    let selection = second.source.as_ref().expect("a store-backed selection");
    assert!(selection.overrode(), "{}", selection.line());
    assert_eq!(
        capsules_in("codex", &delivered(&second)),
        chain.origin_capsules,
        "with nothing appended the origin loses nothing and carries every capsule"
    );
}

/// **Row 2 of the table.** Only the origin advanced, so it holds both the newer
/// turns and the capsules.
#[test]
fn when_only_the_origin_advanced_it_holds_everything() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let chain = chain();

    work_in(&chain.origin, "codex", 5);

    let second = convert(&chain.stored, "cod", &chain.intermediate).expect("claude -> codex");
    let selection = second.source.as_ref().expect("a store-backed selection");
    assert_eq!(
        selection.chosen().expect("a chosen source").key,
        SessionKey::new("codex", chain.origin_id()),
        "{}",
        selection.line()
    );
    assert!(
        holds_the_work(&delivered(&second)),
        "the origin's own newer turns must arrive: {}",
        selection.line()
    );
}

/// **Row 4 of the table.** Both advanced. Nothing here can merge two
/// incarnations, so the session the user named is read — which is what they would
/// have got with `--no-store` — and both costs are stated.
#[test]
fn genuine_divergence_reads_the_named_session_and_says_what_each_side_costs() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let chain = chain();

    work_in(&chain.origin, "codex", 5);
    work_in(&chain.intermediate, "claude-code", 25);

    let second = convert(&chain.stored, "cod", &chain.intermediate).expect("claude -> codex");
    let selection = second.source.as_ref().expect("a store-backed selection");

    assert!(
        !selection.overrode(),
        "a record this design cannot merge must fall back to the session the user named, which \
         is what `--no-store` would have delivered: {}",
        selection.line()
    );
    assert!(
        holds_the_work(&delivered(&second)),
        "the named session's own work must arrive: {}",
        selection.line()
    );
    let line = selection.line();
    for expected in ["cannot merge", "gives up", "is missing"] {
        assert!(
            line.contains(expected),
            "a divergence has to state the cost of both sides; no {expected:?} in: {line}"
        );
    }
    assert!(
        second
            .warnings
            .iter()
            .any(|warning| warning.contains("cannot merge")),
        "and it has to be loud, not only in the source line: {:?}",
        second.warnings
    );
}

/// A record written before derived snapshots existed cannot be judged, and an
/// unknown must not be read as "did not advance" — that is the defect again.
///
/// It resolves the same way divergence does: read what the user named, which is
/// never worse than `--no-store`, and say why.
#[test]
fn a_derived_incarnation_with_no_snapshot_falls_back_to_the_named_session() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let chain = chain();

    // Strip the snapshot the way a record written by the previous build has it:
    // absent. Records are never migrated, so this shape is permanent.
    let store_root = chain.tmp.path().join("store");
    let record = std::fs::read_dir(store_root.join("records"))
        .expect("records")
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("record.json"))
        .find(|path| path.is_file())
        .expect("one record");
    let mut json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&record).expect("read")).expect("parse");
    let mut stripped = 0;
    for incarnation in json["incarnations"]
        .as_array_mut()
        .expect("incarnations")
        .iter_mut()
    {
        let role = incarnation["role"].as_object_mut().expect("a role object");
        if role.get("role").and_then(|tag| tag.as_str()) == Some("derived")
            && role.remove("snapshot").is_some()
        {
            stripped += 1;
        }
    }
    assert_eq!(stripped, 1, "one derived snapshot to strip");
    std::fs::write(&record, serde_json::to_vec_pretty(&json).expect("encode")).expect("write");

    let second = convert(&chain.stored, "cod", &chain.intermediate).expect("claude -> codex");
    let selection = second.source.as_ref().expect("a store-backed selection");
    assert!(
        !selection.overrode(),
        "an unknown must not hand the choice to the older-but-richer incarnation: {}",
        selection.line()
    );
}

impl Chain {
    /// The Claude session id the first hop minted, which is how the store knows
    /// the intermediate.
    fn intermediate_id(&self) -> String {
        self.intermediate
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_string())
            .unwrap_or_default()
    }

    /// The Codex session id, read out of the copied rollout's own first line.
    fn origin_id(&self) -> String {
        let text = std::fs::read_to_string(&self.origin).expect("read the origin");
        let first = text.lines().next().expect("a first line");
        serde_json::from_str::<serde_json::Value>(first)
            .ok()
            .and_then(|line| {
                line.pointer("/payload/id")
                    .and_then(|id| id.as_str())
                    .map(str::to_string)
            })
            .expect("the rollout names its own session id")
    }
}

/// `--archive` earns its cost exactly once, and this is the once: the live
/// rollout is gone and the conversation has to come back out of the byte copy.
///
/// The archive is a copy of precisely the bytes the store snapshotted, so it is
/// still the richest source for a Codex target and still holds nothing appended
/// since. Letting it inherit the missing live file's `Unavailable` made it an
/// *unknown*, an unknown makes the record unmergeable, and an unmergeable record
/// defers to the session the user named — the Claude derivative, which is the one
/// incarnation that carries none of the sealed material the copy was paid for. So
/// the second hop arrived with zero capsules while a perfect copy of them sat in
/// the record directory.
#[test]
fn an_archived_origin_is_what_the_second_hop_reads_once_the_rollout_is_gone() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let _redirect = redirect(tmp.path());

    let origin = tmp.path().join("rollout.jsonl");
    std::fs::copy(fixture(CODEX_WITH_CAPSULES), &origin).expect("copy the fixture");
    let origin_capsules = capsules_in("codex", &origin);
    assert!(
        origin_capsules > 0,
        "the fixture must carry sealed material"
    );

    let stored = pipeline(Some(
        Store::open_at(tmp.path().join("store")).expect("open store"),
    ));
    let first = convert(&stored, "cc", &origin).expect("codex -> claude");
    let intermediate = delivered(&first);
    assert_eq!(capsules_in("claude-code", &intermediate), 0);

    // What `--archive` does, on the record the first hop just created: the
    // origin's key comes back out of the record rather than being reconstructed,
    // so this does not depend on how the id was derived.
    let store = stored.store.as_ref().expect("a store-backed pipeline");
    let record = store
        .list()
        .expect("list")
        .into_iter()
        .next()
        .expect("one conversation");
    let codex_key = record.origin().expect("an origin").key.clone();
    store
        .ingest_origin(&codex_key, &origin, OriginPolicy::Archive)
        .expect("archive the origin");

    // The user cleared out `~/.codex/sessions`. Only the copy is left.
    std::fs::remove_file(&origin).expect("delete the live rollout");

    let second = convert(&stored, "cod", &intermediate).expect("claude -> codex");
    let selection = second.source.as_ref().expect("a reported source");
    let chosen = selection.chosen().expect("a chosen source");
    assert_eq!(
        chosen.key,
        codex_key,
        "the archive is still the best source for a codex target: {}",
        selection.line()
    );
    let written = second
        .written
        .as_ref()
        .expect("archived second-hop recovery must write a native rollout");
    assert!(
        !written.paths.is_empty(),
        "archived second-hop recovery MUST write a fresh resumable Codex file instead of pointing at the deleted origin"
    );
    let registry = ProviderRegistry::default_registry();
    let codex_provider = registry.find_by_slug("codex").expect("codex provider");
    assert!(
        codex_provider
            .owns_session_candidates(&written.session_id)
            .iter()
            .any(|p| p == &written.paths[0]),
        "Codex must natively discover the restored second-hop session '{}'",
        written.session_id
    );
    assert_eq!(
        capsules_in("codex", &delivered(&second)),
        origin_capsules,
        "every capsule --archive was paid for has to come back: {}",
        selection.line()
    );
    assert!(
        selection.line().contains("from the archived copy"),
        "and the fallback is stated: {}",
        selection.line()
    );
}

/// The same chain with no store loses all of it — which is the defect, measured.
#[test]
fn the_same_second_hop_without_a_store_arrives_empty() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let _redirect = redirect(tmp.path());

    let origin = fixture(CODEX_WITH_CAPSULES);
    assert!(capsules_in("codex", &origin) > 0);

    let bare = pipeline(None);
    let first = convert(&bare, "cc", &origin).expect("codex -> claude");
    let second = convert(&bare, "cod", &delivered(&first)).expect("claude -> codex");

    assert!(second.source.is_none(), "no store, so no selection");
    assert_eq!(
        capsules_in("codex", &delivered(&second)),
        0,
        "without the store the second hop can only carry what the first one left"
    );
}

// ---------------------------------------------------------------------------
// `--no-store` is exactly what the pipeline did before the store existed
// ---------------------------------------------------------------------------

/// No store means nothing was consulted and nothing was created.
///
/// The filesystem half matters as much as the result half: `Store::open` creates
/// its root on first use, so "the store was not consulted" and "no store appeared
/// on disk" are two different claims and both are the flag's promise.
#[test]
fn no_store_consults_nothing_and_creates_nothing() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let _redirect = redirect(tmp.path());
    let would_be = tmp.path().join("store");
    let _store_env = EnvGuard::set("AGS_STORE", &would_be);

    let result = convert(&pipeline(None), "cc", &fixture(CODEX_WITH_CAPSULES))
        .expect("codex -> claude with no store");

    assert!(result.source.is_none());
    assert!(
        !would_be.exists(),
        "a `--no-store` run created {}",
        would_be.display()
    );
    assert!(
        result
            .warnings
            .iter()
            .all(|warning| !warning.contains("session store")),
        "a run with no store must not mention one: {:?}",
        result.warnings
    );
}

/// `codex → codex` stays byte-identical through `--no-store`.
///
/// Byte-identical in the strongest available sense, which is why this is the
/// regression test the design names: the pipeline writes nothing at all, points
/// the resume command back at the session's own id, and the file it names is the
/// same bytes afterwards as before.
#[test]
fn codex_into_itself_stays_byte_identical_through_no_store() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let _redirect = redirect(tmp.path());

    let origin = fixture(CODEX_WITH_CAPSULES);
    let before = std::fs::read(&origin).expect("read fixture");

    let result = convert(&pipeline(None), "cod", &origin).expect("codex -> codex");
    let written = result.written.as_ref().expect("resume metadata");

    assert_eq!(result.fidelity, Fidelity::ByteIdentical);
    assert!(result.losses.is_empty());
    assert!(
        written.paths.is_empty(),
        "a same-provider conversion writes nothing: {:?}",
        written.paths
    );
    assert_eq!(written.session_id, result.canonical_session.session_id);
    assert_eq!(
        std::fs::read(&origin).expect("re-read fixture"),
        before,
        "the source bytes were modified by a conversion that claims to be byte-identical"
    );
}

/// `--no-store` writes the same bytes as a store that has nothing better.
///
/// Everything a writer mints fresh on every call — the target session id, the
/// write timestamp — is normalised away by [`normalise`], and the test proves its
/// own mask before it uses it: two `--no-store` runs must normalise equal, which
/// they cannot do if the mask is letting a genuinely variable field through.
/// Only then is the store-backed run compared against them.
#[test]
fn no_store_writes_the_same_bytes_as_a_store_with_nothing_better() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let _redirect = redirect(tmp.path());
    let origin = fixture(CODEX_WITH_CAPSULES);

    let bare = pipeline(None);
    let first = convert(&bare, "cc", &origin).expect("run one");
    let second = convert(&bare, "cc", &origin).expect("run two");

    // A store that has never seen this conversation ingests it as the origin,
    // ranks a single incarnation, and chooses exactly what was named.
    let stored = pipeline(Some(
        Store::open_at(tmp.path().join("store")).expect("open store"),
    ));
    let third = convert(&stored, "cc", &origin).expect("run three");
    assert!(
        third
            .source
            .as_ref()
            .is_some_and(|selection| !selection.overrode()),
        "a store with one incarnation has nothing better to offer"
    );

    let baseline = normalise(&first);
    assert_eq!(
        baseline,
        normalise(&second),
        "two identical `--no-store` runs did not normalise equal, so the mask below cannot be \
         trusted to prove anything about the store"
    );
    assert_eq!(
        baseline,
        normalise(&third),
        "a store-backed conversion wrote different bytes than `--no-store` did"
    );
}

/// A written session's bytes with the minted id and the write time masked out.
fn normalise(result: &ConversionResult) -> Vec<String> {
    let path = delivered(result);
    let text = std::fs::read_to_string(&path).expect("read written session");
    text.lines()
        .map(
            |line| match serde_json::from_str::<serde_json::Value>(line) {
                Ok(mut value) => {
                    mask(&mut value);
                    value.to_string()
                }
                // Not JSON, so nothing in it was minted by a serializer either.
                Err(_) => line.to_string(),
            },
        )
        .collect()
}

/// Blank every string that is a UUID or an RFC-3339 timestamp, recursively.
///
/// By *shape* rather than by key name, because a mask that has to be told where
/// to look grows a hole every time a writer adds a field. Neither shape can
/// carry conversation content: a uuid is an identifier this run minted and a
/// timestamp is when it ran.
fn mask(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => {
            if is_uuid(text) {
                *text = "<uuid>".to_string();
            } else if is_timestamp(text) {
                *text = "<timestamp>".to_string();
            } else {
                *text = mask_simple_uuids(text);
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(mask),
        serde_json::Value::Object(fields) => {
            fields.iter_mut().for_each(|(_, field)| mask(field));
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && [8, 13, 18, 23]
            .iter()
            .all(|at| text.as_bytes()[*at] == b'-')
        && text
            .bytes()
            .enumerate()
            .all(|(at, byte)| byte.is_ascii_hexdigit() || [8, 13, 18, 23].contains(&at))
}

/// Replace every embedded hyphen-free uuid, such as Claude Code's
/// `msg_ags_<32 hex>` message ids.
///
/// A run of *exactly* 32 hex digits, so that a 40-character git object name and a
/// 64-character digest — both of which are content — are left alone.
fn mask_simple_uuids(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < bytes.len() {
        let run = bytes[at..]
            .iter()
            .take_while(|byte| byte.is_ascii_hexdigit())
            .count();
        if run == 32 {
            out.push_str("<simple-uuid>");
        } else {
            out.push_str(&text[at..at + run.max(1)]);
        }
        at += run.max(1);
    }
    out
}

fn is_timestamp(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= 19
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
}

// ---------------------------------------------------------------------------
// A broken store is a warning, never a failed conversion
// ---------------------------------------------------------------------------

/// A store this build may not write to does not take the conversion with it.
///
/// The conservative half of turning the store on by default: `store.json` from a
/// newer build stays readable and refuses every write, and a conversion that
/// worked before the store existed has to keep working. The failure is reported —
/// a silently absent store looks exactly like one with nothing to say.
#[test]
fn a_store_the_pipeline_may_not_write_degrades_to_a_warning() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let _redirect = redirect(tmp.path());

    let root = tmp.path().join("store");
    std::fs::create_dir_all(&root).expect("create store root");
    std::fs::write(
        root.join("store.json"),
        serde_json::json!({ "store_version": u32::MAX }).to_string(),
    )
    .expect("write a store from the future");

    let stored = pipeline(Some(Store::open_at(&root).expect("open a future store")));
    let result = convert(&stored, "cc", &fixture(CODEX_WITH_CAPSULES))
        .expect("a store from the future must not fail a conversion");

    assert!(result.written.is_some(), "the session was still written");
    assert!(
        result.source.is_none(),
        "nothing could be ingested, so there is no selection to report"
    );
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning.contains("session store")),
        "the store's refusal must be reported, not swallowed: {:?}",
        result.warnings
    );
}

// ---------------------------------------------------------------------------
// A record id is an identifier a provider can be pointed at
// ---------------------------------------------------------------------------

/// `resume <record-id>` resolves to a session the target can actually resume.
///
/// The target's own incarnation first, because it needs no conversion; the origin
/// when the target has never seen this conversation.
#[test]
fn a_record_id_resolves_to_the_session_a_provider_can_resume() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let store = Store::open_at(tmp.path().join("store")).expect("open store");
    let session = tmp.path().join("origin.jsonl");
    std::fs::write(&session, "{}\n").expect("write a session file");

    let codex = SessionKey::new("codex", "codex-1");
    let record = store
        .ingest_origin(&codex, &session, OriginPolicy::Reference)
        .expect("ingest");

    // Only the origin so far: every target resolves to it.
    for target in ["codex", "claude-code", "gemini"] {
        assert_eq!(
            berth::launch::session_named_by_record(&record, target),
            Some(&codex),
            "a record with one incarnation names it for every target"
        );
    }

    let claude = SessionKey::new("claude-code", "cc-1");
    let record = store
        .record_conversion(
            &record.id,
            berth::store::DerivedWrite {
                key: claude.clone(),
                path: tmp.path().join("derived.jsonl"),
                from: codex.clone(),
                fidelity: Fidelity::HistoryIncomplete,
                losses: Vec::new(),
            },
        )
        .expect("record conversion");

    assert_eq!(
        berth::launch::session_named_by_record(&record, "claude-code"),
        Some(&claude),
        "the target's own incarnation needs no conversion, so it comes first"
    );
    assert_eq!(
        berth::launch::session_named_by_record(&record, "codex"),
        Some(&codex)
    );
    assert_eq!(
        berth::launch::session_named_by_record(&record, "gemini"),
        Some(&codex),
        "a target with no incarnation falls back to the conversation's origin"
    );
}

#[test]
fn drop_reasoning_after_prior_conversion_re_converts_from_source_and_drops_reasoning() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let _redirect = redirect(tmp.path());

    const REASONING_SENTINEL: &str = "DROP_REASONING_TEST_SENTINEL_9f3c";
    let origin = tmp.path().join("rollout.jsonl");
    let fixture_raw = std::fs::read_to_string(fixture(CODEX_WITH_CAPSULES)).expect("read fixture");
    let seeded_raw = fixture_raw.replacen(
        "\"summary\": []",
        &format!(
            "\"summary\": [{{\"type\": \"summary_text\", \"text\": \"{REASONING_SENTINEL}\"}}]"
        ),
        1,
    );
    assert!(
        seeded_raw.contains(REASONING_SENTINEL),
        "fixture must contain a Codex reasoning item with empty summary to seed"
    );
    std::fs::write(&origin, seeded_raw).expect("write seeded codex origin");
    let origin_capsules = capsules_in("codex", &origin);
    assert!(origin_capsules > 0);

    let stored = pipeline(Some(
        Store::open_at(tmp.path().join("store")).expect("open store"),
    ));

    // 1. Initial Codex -> Claude conversion WITHOUT --drop-reasoning.
    let first = convert(&stored, "cc", &origin).expect("first codex -> claude");
    let first_written = first.written.as_ref().expect("first write");
    let first_path = first_written.paths[0].clone();
    let first_raw = std::fs::read_to_string(&first_path).expect("read first claude");

    // 2. Re-convert the SAME Codex session into Claude WITH --drop-reasoning.
    // Must NOT silently reuse the earlier derived Claude session via same-provider short-circuit!
    let named = origin
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let dropped = stored
        .convert(
            "cc",
            &named,
            ConvertOptions {
                source_hint: Some(origin.display().to_string()),
                budget: berth::budget::ContextBudget::requested(None, None, true),
                ..ConvertOptions::default()
            },
        )
        .expect("second codex -> claude with --drop-reasoning");

    assert_eq!(dropped.source_provider, "codex");
    assert_eq!(dropped.target_provider, "claude-code");
    assert!(
        !dropped
            .warnings
            .iter()
            .any(|w| w.contains("Source and target provider are the same")),
        "must not short-circuit onto prior derived Claude session: {:?}",
        dropped.warnings
    );
    let dropped_written = dropped.written.as_ref().expect("second write");
    assert_ne!(
        dropped_written.session_id, first_written.session_id,
        "re-conversion with --drop-reasoning must write a fresh Claude session UUID"
    );
    assert!(
        !dropped_written.paths.is_empty(),
        "re-conversion must actually write a file"
    );
    let dropped_raw =
        std::fs::read_to_string(&dropped_written.paths[0]).expect("read dropped claude");
    assert!(
        dropped_raw.len() < first_raw.len(),
        "dropping reasoning should shrink transcript ({} vs {})",
        dropped_raw.len(),
        first_raw.len()
    );
    assert!(
        dropped
            .losses
            .iter()
            .any(|l| l.kind == berth::ir::LossKind::Reasoning),
        "expected Reasoning loss when --drop-reasoning is applied, got {:?}",
        dropped.losses
    );

    // Independently parse both written Claude transcripts and prove the fixture's
    // readable reasoning payload arrived on the normal conversion and was completely
    // stripped from the `--drop-reasoning` output!
    let registry = ProviderRegistry::default_registry();
    let cc_provider = registry.find_by_slug("claude-code").unwrap();
    let has_reasoning_or_sentinel = |path: &Path| -> (usize, bool) {
        let ir = cc_provider
            .read_session_ir(path)
            .expect("read claude IR")
            .expect("claude structured reader");
        let mut reasoning_events = 0usize;
        let mut sentinel_visible = false;
        for ev in ir.model_visible() {
            match &ev.body {
                berth::ir::Body::Reasoning { text, summary } => {
                    reasoning_events += 1;
                    if text
                        .as_deref()
                        .is_some_and(|t| t.contains(REASONING_SENTINEL))
                        || summary.iter().any(|s| s.contains(REASONING_SENTINEL))
                    {
                        sentinel_visible = true;
                    }
                }
                berth::ir::Body::Message { blocks, .. }
                    if blocks.iter().any(|b| match b {
                        berth::ir::Block::Text { text } => text.contains(REASONING_SENTINEL),
                        _ => false,
                    }) =>
                {
                    sentinel_visible = true;
                }
                _ => {}
            }
        }
        (reasoning_events, sentinel_visible)
    };
    let (_, first_has_sentinel) = has_reasoning_or_sentinel(&first_path);
    assert!(
        first_has_sentinel,
        "initial conversion without --drop-reasoning must preserve the readable reasoning payload"
    );
    let (dropped_reasoning_events, dropped_has_sentinel) =
        has_reasoning_or_sentinel(&dropped_written.paths[0]);
    assert_eq!(
        dropped_reasoning_events, 0,
        "written Claude transcript with --drop-reasoning MUST contain zero reasoning events"
    );
    assert!(
        !dropped_has_sentinel && !dropped_raw.contains(REASONING_SENTINEL),
        "written Claude transcript with --drop-reasoning MUST strip the fixture's reasoning payload"
    );

    // 3. Direct same-provider request with ANY non-unlimited context budget must fail
    //    explicitly across the full (budget x enrich x dry_run) matrix AND must NOT
    //    mutate/ingest into a fresh session store!
    let budgets = [
        (
            "drop-reasoning",
            berth::budget::ContextBudget::requested(None, None, true),
        ),
        (
            "max-context-tokens",
            berth::budget::ContextBudget::requested(Some(500), None, false),
        ),
        (
            "max-tool-output",
            berth::budget::ContextBudget::requested(None, Some(100), false),
        ),
    ];
    let isolated_store_dir = tmp.path().join("rejected-same-provider-store");
    let isolated_pipeline = pipeline(Some(
        Store::open_at(isolated_store_dir.clone()).expect("open isolated store"),
    ));
    let snapshot_tree = |root: &Path| -> Vec<(PathBuf, Vec<u8>)> {
        let mut items = Vec::new();
        if !root.exists() {
            return items;
        }
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    let rel = p.strip_prefix(root).unwrap_or(&p).to_path_buf();
                    if p.is_dir() {
                        items.push((rel, Vec::new()));
                        stack.push(p);
                    } else {
                        let bytes = std::fs::read(&p).unwrap_or_default();
                        items.push((rel, bytes));
                    }
                }
            }
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        items
    };
    let before_tree = snapshot_tree(&isolated_store_dir);
    for (label, budget) in budgets {
        for (enrich, dry_run) in [(false, false), (false, true), (true, false), (true, true)] {
            let same_provider_err = isolated_pipeline
                .convert(
                    "cc",
                    &first_written.session_id,
                    ConvertOptions {
                        source_hint: Some(first_path.display().to_string()),
                        enrich,
                        dry_run,
                        budget,
                        ..ConvertOptions::default()
                    },
                )
                .expect_err(
                    "same-provider budget flags must fail explicitly across all enrich/dry_run combinations",
                );
            assert!(
                same_provider_err.to_string().contains("cross-provider"),
                "budget={label} enrich={enrich} dry_run={dry_run} got: {same_provider_err}"
            );
        }
    }
    let after_tree = snapshot_tree(&isolated_store_dir);
    assert_eq!(
        before_tree, after_tree,
        "rejected same-provider budgeted conversions must leave every nested file and byte in the store unchanged"
    );

    // 4. Subsequent untransformed conversion back to Codex still recovers the Codex origin capsules.
    let back = convert(&stored, "cod", &dropped_written.paths[0]).expect("claude -> codex");
    assert_eq!(
        capsules_in("codex", &delivered(&back)),
        origin_capsules,
        "untransformed return hop must still select the Codex origin"
    );

    // 5. After a derived Claude session advances independently, an explicit budgeted
    //    re-conversion of the Codex origin still reads from the Codex origin (stripping
    //    the reasoning sentinel), while an untransformed return hop preserves the work.
    work_in(&first_path, "claude-code", 5);
    let dropped_after_advance = stored
        .convert(
            "cc",
            &named,
            ConvertOptions {
                source_hint: Some(origin.display().to_string()),
                budget: berth::budget::ContextBudget::requested(None, None, true),
                ..ConvertOptions::default()
            },
        )
        .expect("repeat codex -> claude with --drop-reasoning after derivative advanced");
    assert_eq!(dropped_after_advance.source_provider, "codex");
    assert_eq!(dropped_after_advance.target_provider, "claude-code");
    let dropped_after_written = dropped_after_advance
        .written
        .as_ref()
        .expect("repeat dropped write");
    let (after_reasoning_events, after_has_sentinel) =
        has_reasoning_or_sentinel(&dropped_after_written.paths[0]);
    assert_eq!(after_reasoning_events, 0);
    assert!(!after_has_sentinel);

    let back_advanced = convert(&stored, "cod", &first_path).expect("advanced claude -> codex");
    assert!(
        holds_the_work(&delivered(&back_advanced)),
        "advanced derivative must still win when converting back without transformations"
    );
}

#[test]
fn transformed_record_id_resume_refuses_replaced_discoverable_codex_rollout() {
    let _lock = ENV.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let codex_home = tmp.path().join("codex");
    let claude_home = tmp.path().join("claude");
    let store_dir = tmp.path().join("store");
    let sessions_day = codex_home.join("sessions/2026/01/01");
    std::fs::create_dir_all(&sessions_day).expect("create codex sessions dir");
    std::fs::create_dir_all(&claude_home).expect("create claude dir");

    let sid_a = "019c3eae-94c3-7d73-9b2a-aaaaaaaaaaaa";
    let sid_b = "019c3eae-94c3-7d73-9b2a-bbbbbbbbbbbb";
    let rollout_a = sessions_day.join(format!("rollout-2026-01-01T00-00-00-{sid_a}.jsonl"));

    let make_codex_rollout = |sid: &str, msg: &str| {
        format!(
            "{{\"type\":\"session_meta\",\"timestamp\":1737100000.0,\"payload\":{{\"id\":\"{sid}\",\"cwd\":\"/tmp\"}}}}\n\
             {{\"type\":\"event_msg\",\"timestamp\":1737100001.0,\"payload\":{{\"type\":\"user_message\",\"message\":\"{msg}\"}}}}\n\
             {{\"type\":\"response_item\",\"timestamp\":1737100002.0,\"payload\":{{\"role\":\"assistant\",\"content\":[{{\"type\":\"output_text\",\"text\":\"reply to {msg}\"}}]}}}}\n"
        )
    };

    std::fs::write(&rollout_a, make_codex_rollout(sid_a, "original session A"))
        .expect("write rollout A");
    let orig_a_bytes = std::fs::read(&rollout_a).expect("read rollout A");
    let orig_a_mtime = std::fs::metadata(&rollout_a)
        .expect("stat rollout A")
        .modified()
        .expect("mtime rollout A");

    let store = Store::open_at(store_dir.clone()).expect("open store");
    let rec = store
        .ingest_origin(
            &SessionKey::new("codex", sid_a),
            &rollout_a,
            berth::store::OriginPolicy::Reference,
        )
        .expect("ingest origin A");

    let count_jsonl = |dir: &Path| -> usize {
        let mut count = 0usize;
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            if let Ok(rd) = std::fs::read_dir(&d) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.extension().is_some_and(|e| e == "jsonl") {
                        count += 1;
                    }
                }
            }
        }
        count
    };

    // 1. Replace discoverable rollout A's contents with valid Codex session B
    //    while keeping A's filename (`rollout-...-<sid_a>.jsonl`). Provider-slug
    //    fallback rediscovers this exact file by filename suffix, and the CLI
    //    MUST refuse to convert B and MUST NOT ingest B or write any Claude file!
    std::fs::write(&rollout_a, make_codex_rollout(sid_b, "hijacked session B"))
        .expect("replace rollout A with B");

    let out_b = std::process::Command::new(env!("CARGO_BIN_EXE_berth"))
        .args(["convert", "resume", "cc", &rec.id, "--drop-reasoning"])
        .env("CODEX_HOME", &codex_home)
        .env("CLAUDE_HOME", &claude_home)
        .env("AGS_STORE", &store_dir)
        .output()
        .expect("run berth convert resume");
    assert!(
        !out_b.status.success(),
        "replaced rollout with different session ID MUST fail closed; stdout={} stderr={}",
        String::from_utf8_lossy(&out_b.stdout),
        String::from_utf8_lossy(&out_b.stderr)
    );
    let stderr_b = String::from_utf8_lossy(&out_b.stderr);
    assert!(
        stderr_b.contains("diverged from its recorded session-store snapshot")
            || stderr_b.contains("does not match expected codex session"),
        "expected snapshot divergence or mismatched session identity error, got: {stderr_b}"
    );
    assert_eq!(
        count_jsonl(&claude_home),
        0,
        "refused conversion MUST NOT write any Claude session file"
    );
    assert!(
        store
            .find_by_session(&SessionKey::new("codex", sid_b))
            .expect("store lookup")
            .is_none(),
        "refused conversion MUST NOT ingest hijacked session B into store"
    );

    // 2. Replace rollout A with DIFFERENT conversation bytes while keeping
    //    session ID A -> snapshot check MUST ALSO refuse conversion!
    std::fs::write(
        &rollout_a,
        make_codex_rollout(sid_a, "rewritten different conversation keeping id A"),
    )
    .expect("rewrite rollout A with diverged bytes");

    let out_div = std::process::Command::new(env!("CARGO_BIN_EXE_berth"))
        .args(["convert", "resume", "cc", &rec.id, "--drop-reasoning"])
        .env("CODEX_HOME", &codex_home)
        .env("CLAUDE_HOME", &claude_home)
        .env("AGS_STORE", &store_dir)
        .output()
        .expect("run berth convert resume on diverged bytes");
    assert!(
        !out_div.status.success(),
        "diverged rollout keeping same session ID MUST fail closed; stdout={} stderr={}",
        String::from_utf8_lossy(&out_div.stdout),
        String::from_utf8_lossy(&out_div.stderr)
    );
    let stderr_div = String::from_utf8_lossy(&out_div.stderr);
    assert!(
        stderr_div.contains("diverged from its recorded session-store snapshot"),
        "expected snapshot divergence refusal, got: {stderr_div}"
    );
    assert_eq!(
        count_jsonl(&claude_home),
        0,
        "refused diverged conversion MUST NOT write any Claude session file"
    );

    // 3. P1-05a: Replace rollout A with DIFFERENT text of the EXACT SAME byte
    //    length, keeping session ID A AND restoring the EXACT SAME mtime!
    //    Digest verification MUST still reject it with zero files written!
    let same_len_content = make_codex_rollout(sid_a, "HIJACKED session X");
    assert_eq!(same_len_content.len(), orig_a_bytes.len());
    std::fs::write(&rollout_a, &same_len_content).expect("write same-len replacement");
    std::fs::File::options()
        .write(true)
        .open(&rollout_a)
        .expect("open rollout for set_modified")
        .set_modified(orig_a_mtime)
        .expect("restore exact mtime");

    let out_same_len = std::process::Command::new(env!("CARGO_BIN_EXE_berth"))
        .args(["convert", "resume", "cc", &rec.id, "--drop-reasoning"])
        .env("CODEX_HOME", &codex_home)
        .env("CLAUDE_HOME", &claude_home)
        .env("AGS_STORE", &store_dir)
        .output()
        .expect("run berth convert resume on same-len same-mtime replacement");
    assert!(
        !out_same_len.status.success(),
        "same-length same-mtime replacement MUST fail digest verification; stdout={} stderr={}",
        String::from_utf8_lossy(&out_same_len.stdout),
        String::from_utf8_lossy(&out_same_len.stderr)
    );
    let stderr_same_len = String::from_utf8_lossy(&out_same_len.stderr);
    assert!(
        stderr_same_len.contains("diverged from its recorded session-store snapshot"),
        "expected snapshot divergence refusal, got: {stderr_same_len}"
    );
    assert_eq!(
        count_jsonl(&claude_home),
        0,
        "same-len same-mtime replacement MUST NOT write any Claude session file"
    );

    // 4. P1-05b: Restore intact rollout A prefix and APPEND a conflicting
    //    second `session_meta` identifying session B + session B's messages
    //    (so prefix digest matches as `Grew`). Both canonical & structured IR
    //    validation MUST reject conflicting session IDs BEFORE store mutation
    //    or writing any target file!
    let mut appended = orig_a_bytes;
    appended.extend_from_slice(make_codex_rollout(sid_b, "appended hijack B").as_bytes());
    std::fs::write(&rollout_a, &appended).expect("append conflicting session_meta B");

    let out_conflict = std::process::Command::new(env!("CARGO_BIN_EXE_berth"))
        .args(["convert", "resume", "cc", &rec.id, "--drop-reasoning"])
        .env("CODEX_HOME", &codex_home)
        .env("CLAUDE_HOME", &claude_home)
        .env("AGS_STORE", &store_dir)
        .output()
        .expect("run berth convert resume on conflicting appended session_meta");
    assert!(
        !out_conflict.status.success(),
        "conflicting appended session_meta MUST fail closed; stdout={} stderr={}",
        String::from_utf8_lossy(&out_conflict.stdout),
        String::from_utf8_lossy(&out_conflict.stderr)
    );
    let stderr_conflict = String::from_utf8_lossy(&out_conflict.stderr);
    assert!(
        stderr_conflict.contains("conflicting session_meta IDs"),
        "expected conflicting session_meta refusal, got: {stderr_conflict}"
    );
    assert_eq!(
        count_jsonl(&claude_home),
        0,
        "conflicting appended session_meta MUST NOT write any Claude session file"
    );
    assert!(
        store
            .find_by_session(&SessionKey::new("codex", sid_b))
            .expect("store lookup")
            .is_none(),
        "conflicting appended session_meta MUST NOT ingest session B into store"
    );

    // 5. P1-05a.1 (live origin, untransformed resume): An ordinary untransformed
    //    `berth convert resume cc <record-id>` on an origin-only record MUST ALSO
    //    verify the origin digest and refuse same-length same-mtime replacement!
    std::fs::write(&rollout_a, &same_len_content).expect("restore same-len replacement");
    std::fs::File::options()
        .write(true)
        .open(&rollout_a)
        .expect("open rollout for set_modified")
        .set_modified(orig_a_mtime)
        .expect("restore exact mtime");

    let out_ordinary_same_len = std::process::Command::new(env!("CARGO_BIN_EXE_berth"))
        .args(["convert", "resume", "cc", &rec.id])
        .env("CODEX_HOME", &codex_home)
        .env("CLAUDE_HOME", &claude_home)
        .env("AGS_STORE", &store_dir)
        .output()
        .expect("run ordinary berth convert resume on same-len same-mtime replacement");
    assert!(
        !out_ordinary_same_len.status.success(),
        "ordinary untransformed record-ID resume MUST refuse same-len same-mtime origin replacement; stdout={} stderr={}",
        String::from_utf8_lossy(&out_ordinary_same_len.stdout),
        String::from_utf8_lossy(&out_ordinary_same_len.stderr)
    );
    assert_eq!(
        count_jsonl(&claude_home),
        0,
        "ordinary refused conversion MUST NOT write any Claude session file"
    );

    // 6. P1-05a (archive CLI E2E): Archive a fresh origin, delete the live file,
    //    tamper the archive with the EXACT SAME length and mtime keeping its ID,
    //    and confirm CLI `berth convert resume cc <arch_rec.id> --drop-reasoning`
    //    fails closed with zero Claude files written!
    let sid_arch = "019c3eae-94c3-7d73-9b2a-cccccccccccc";
    let rollout_arch = sessions_day.join(format!("rollout-2026-01-01T00-00-01-{sid_arch}.jsonl"));
    let orig_arch_text = make_codex_rollout(sid_arch, "archived origin CC");
    std::fs::write(&rollout_arch, &orig_arch_text).expect("write archived origin");
    let arch_rec = store
        .ingest_origin(
            &SessionKey::new("codex", sid_arch),
            &rollout_arch,
            berth::store::OriginPolicy::Archive,
        )
        .expect("ingest archived origin");
    let archived_copy = store
        .archived_origin_path(&arch_rec)
        .expect("archived copy path");
    let arch_mtime = std::fs::metadata(&archived_copy)
        .expect("stat archive")
        .modified()
        .expect("mtime archive");
    let tampered_arch_text = make_codex_rollout(sid_arch, "TAMPERED origin XX");
    assert_eq!(tampered_arch_text.len(), orig_arch_text.len());
    std::fs::write(&archived_copy, &tampered_arch_text).expect("tamper archive");
    std::fs::File::options()
        .write(true)
        .open(&archived_copy)
        .expect("open archive for set_modified")
        .set_modified(arch_mtime)
        .expect("restore exact archive mtime");
    std::fs::remove_file(&rollout_arch).expect("remove live archived rollout");

    let out_tampered_arch = std::process::Command::new(env!("CARGO_BIN_EXE_berth"))
        .args(["convert", "resume", "cc", &arch_rec.id, "--drop-reasoning"])
        .env("CODEX_HOME", &codex_home)
        .env("CLAUDE_HOME", &claude_home)
        .env("AGS_STORE", &store_dir)
        .output()
        .expect("run berth convert resume on tampered archive");
    assert!(
        !out_tampered_arch.status.success(),
        "same-len same-mtime tampered archive MUST fail closed; stdout={} stderr={}",
        String::from_utf8_lossy(&out_tampered_arch.stdout),
        String::from_utf8_lossy(&out_tampered_arch.stderr)
    );
    assert_eq!(
        count_jsonl(&claude_home),
        0,
        "tampered archive MUST NOT write any Claude session file"
    );

    // 7. P1-05b.1: Legitimate store reselection on untransformed record-ID resume!
    //    Restore intact rollout A, convert A -> Claude (creating a derived Claude
    //    incarnation), then legitimately append a new turn to Codex origin A.
    //    An untransformed `berth convert resume cc <rec.id>` initially names the
    //    Claude derivative, store ranking reselects the advanced Codex origin A,
    //    and conversion MUST SUCCEED and include the newly appended turn!
    let orig_a_text = make_codex_rollout(sid_a, "original session A");
    std::fs::write(&rollout_a, &orig_a_text).expect("restore intact rollout A");
    std::fs::File::options()
        .write(true)
        .open(&rollout_a)
        .expect("open rollout A")
        .set_modified(orig_a_mtime)
        .expect("restore mtime A");

    let first_conv = std::process::Command::new(env!("CARGO_BIN_EXE_berth"))
        .args(["convert", "resume", "cc", &rec.id])
        .env("CODEX_HOME", &codex_home)
        .env("CLAUDE_HOME", &claude_home)
        .env("AGS_STORE", &store_dir)
        .output()
        .expect("initial conversion of intact rollout A");
    assert!(
        first_conv.status.success(),
        "initial conversion of intact rollout A must succeed; stderr={}",
        String::from_utf8_lossy(&first_conv.stderr)
    );
    let claude_count_after_first = count_jsonl(&claude_home);
    assert_eq!(claude_count_after_first, 1);

    // Append a legitimate follow-up turn to Codex origin A (no conflicting session_meta!).
    let mut grown_a = orig_a_text;
    grown_a.push_str(
        "{\"type\":\"event_msg\",\"timestamp\":1737100010.0,\"payload\":{\"type\":\"user_message\",\"message\":\"ADVANCE_TURN_MARKER_77\"}}\n\
         {\"type\":\"response_item\",\"timestamp\":1737100011.0,\"payload\":{\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"reply to advance turn\"}]}}\n",
    );
    std::fs::write(&rollout_a, &grown_a).expect("append legitimate turn to rollout A");

    let reselect_conv = std::process::Command::new(env!("CARGO_BIN_EXE_berth"))
        .args(["convert", "resume", "cc", &rec.id])
        .env("CODEX_HOME", &codex_home)
        .env("CLAUDE_HOME", &claude_home)
        .env("AGS_STORE", &store_dir)
        .output()
        .expect("untransformed record-ID resume after Codex origin advanced");
    assert!(
        reselect_conv.status.success(),
        "legitimate store reselection from Claude derivative to advanced Codex origin MUST succeed; stdout={} stderr={}",
        String::from_utf8_lossy(&reselect_conv.stdout),
        String::from_utf8_lossy(&reselect_conv.stderr)
    );
    assert!(
        count_jsonl(&claude_home) > claude_count_after_first,
        "reselected advanced Codex origin should write a fresh Claude session"
    );
    let mut found_advance_marker = false;
    let mut stack = vec![claude_home.clone()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|e| e == "jsonl")
                    && std::fs::read_to_string(&p)
                        .unwrap_or_default()
                        .contains("ADVANCE_TURN_MARKER_77")
                {
                    found_advance_marker = true;
                }
            }
        }
    }
    assert!(
        found_advance_marker,
        "reselected Claude session MUST contain the newly appended turn ADVANCE_TURN_MARKER_77"
    );

    // 8. R8 P1-04 (same-provider archive recovery): Archive a Codex origin,
    //    overwrite the live discoverable Codex rollout with a DIFFERENT session,
    //    and run ordinary same-provider `berth convert resume cod <rec_id>`!
    //    It MUST NOT take the `ByteIdentical` no-write shortcut pointing at the
    //    hijacked live session ID; it MUST restore the verified archived content
    //    into a fresh Codex session file with a new session ID!
    let sid_sp = "019c3eae-94c3-7d73-9b2a-dddddddddddd";
    let rollout_sp = sessions_day.join(format!("rollout-2026-01-01T00-00-02-{sid_sp}.jsonl"));
    std::fs::write(
        &rollout_sp,
        make_codex_rollout(sid_sp, "ARCHIVED_RESTORE_SENTINEL_88"),
    )
    .expect("write same-provider archived origin");
    let sp_rec = store
        .ingest_origin(
            &SessionKey::new("codex", sid_sp),
            &rollout_sp,
            berth::store::OriginPolicy::Archive,
        )
        .expect("archive same-provider origin");
    // Overwrite live file with a hijacked replacement keeping the same filename!
    std::fs::write(
        &rollout_sp,
        make_codex_rollout(sid_sp, "HIJACKED_LIVE_CONTENT_99"),
    )
    .expect("hijack live same-provider rollout");

    let sp_out = std::process::Command::new(env!("CARGO_BIN_EXE_berth"))
        .args(["--json", "convert", "resume", "cod", &sp_rec.id])
        .env("CODEX_HOME", &codex_home)
        .env("CLAUDE_HOME", &claude_home)
        .env("AGS_STORE", &store_dir)
        .output()
        .expect("same-provider archive recovery via berth convert resume cod");
    assert!(
        sp_out.status.success(),
        "same-provider archive recovery must restore cleanly; stdout={} stderr={}",
        String::from_utf8_lossy(&sp_out.stdout),
        String::from_utf8_lossy(&sp_out.stderr)
    );
    let sp_json: serde_json::Value =
        serde_json::from_slice(&sp_out.stdout).expect("parse JSON resume output");
    assert_eq!(sp_json["ok"], true);
    let target_sid = sp_json["target_session_id"]
        .as_str()
        .expect("target_session_id");
    assert_ne!(
        target_sid, sid_sp,
        "same-provider archive recovery MUST mint a fresh restored session ID instead of resuming hijacked live ID"
    );
    let written_paths = sp_json["written_paths"].as_array().expect("written_paths");
    assert!(
        !written_paths.is_empty(),
        "same-provider archive recovery MUST write a restored native Codex file"
    );
    let restored_path = PathBuf::from(written_paths[0].as_str().expect("written path str"));
    let restored_body = std::fs::read_to_string(&restored_path).expect("read restored Codex file");
    assert!(
        restored_body.contains("ARCHIVED_RESTORE_SENTINEL_88"),
        "restored Codex file must contain verified archived conversation: {restored_body}"
    );
    assert!(
        !restored_body.contains("HIJACKED_LIVE_CONTENT_99"),
        "restored Codex file must NOT contain hijacked live bytes"
    );
}

// ---------------------------------------------------------------------------
// No test may write to the developer's own store
// ---------------------------------------------------------------------------

/// Every test file that runs `ags convert resume` in a child process must redirect the
/// session store.
///
/// The store is on by default, so `ags convert resume …` writes to
/// `dirs::data_dir()/ags` — a real store belonging to whoever is running the
/// suite — unless the test says otherwise. That is not hypothetical: turning the
/// store on made `grok_test::cli_convert_into_grok_is_refused` file a fixture as
/// the origin of a new conversation in the author's own store, pointing at a path
/// inside a `tempfile` directory that was deleted a moment later. The four CLI
/// harnesses already redirect `XDG_DATA_HOME`; that one test builds its command
/// by hand and so bypassed them.
///
/// Checked against the source rather than at run time, because the leak is
/// invisible from inside the test that causes it: the child process succeeds or
/// fails on its own terms and says nothing about which store it used. File-level
/// granularity on purpose — per-invocation would mean parsing Rust, and one
/// mention of a redirect per file is enough to make the omission deliberate
/// rather than forgotten.
#[test]
fn every_cli_test_that_resumes_redirects_the_store() {
    let tests = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut offenders = Vec::new();
    let mut checked = 0usize;

    let mut entries: Vec<PathBuf> = std::fs::read_dir(&tests)
        .expect("read the tests directory")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    entries.sort();

    for path in entries {
        let source = std::fs::read_to_string(&path).expect("read a test file");
        let spawns = source.contains("CARGO_BIN_EXE_berth") || source.contains("cargo_bin");
        if !spawns || !source.contains("\"resume\"") {
            continue;
        }
        checked += 1;
        let redirects = source.contains("AGS_STORE")
            || source.contains("XDG_DATA_HOME")
            || source.contains("--no-store");
        if !redirects {
            offenders.push(
                path.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string(),
            );
        }
    }

    assert!(
        checked > 0,
        "this guard found no CLI test that runs `resume`, so it is guarding nothing"
    );
    assert!(
        offenders.is_empty(),
        "{offenders:?} run `ags convert resume` in a child process without redirecting the session \
         store, so they write into the real one at `dirs::data_dir()/ags`. Set \
         `AGS_STORE` or `XDG_DATA_HOME` to a temp directory on the command, or pass \
         `--no-store`."
    );
}
