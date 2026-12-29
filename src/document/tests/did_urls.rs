//! Text of a document: the genesis placeholder replaced by the DID, repeated member
//! names refused, and relative DID URLs resolved against the document's id.

use super::*;

/// Every occurrence of `did:btcr2:_` in the serialized document is
/// rewritten (did-btcr2#387) — a whole value, a `#fragment` id, a
/// `/path` or `?query` DID URL, text inside a longer string such as a
/// service endpoint URL, an array element, and an object key — and the
/// result is a document again. Nothing is left for a narrower rule to
/// miss, because the first update's `sourceHash` is the hash of exactly
/// this document.
#[test]
fn replace_text_rewrites_every_occurrence_of_the_placeholder() {
    let v = json!({
        "id": "did:btcr2:_",
        "vm": "did:btcr2:_#key-0",
        "path": "did:btcr2:_/path",
        "query": "did:btcr2:_?service=x",
        "endpoint": "https://hub.example/did:btcr2:_",
        "note": "see did:btcr2:_ in the log",
        "list": ["did:btcr2:_", "did:btcr2:_#svc"],
        "did:btcr2:_": "a key",
        "untouched": "did:btcr2:x1other",
    });
    let out = replace_text(&v.to_string(), "did:btcr2:_", "did:btcr2:x1abc").expect("replaces");
    assert_eq!(out["id"], "did:btcr2:x1abc");
    assert_eq!(out["vm"], "did:btcr2:x1abc#key-0");
    assert_eq!(out["path"], "did:btcr2:x1abc/path");
    assert_eq!(out["query"], "did:btcr2:x1abc?service=x");
    assert_eq!(out["endpoint"], "https://hub.example/did:btcr2:x1abc");
    assert_eq!(out["note"], "see did:btcr2:x1abc in the log");
    assert_eq!(out["list"][0], "did:btcr2:x1abc");
    assert_eq!(out["list"][1], "did:btcr2:x1abc#svc");
    assert_eq!(out["did:btcr2:x1abc"], "a key");
    assert_eq!(out["untouched"], "did:btcr2:x1other");

    // And the reverse replacement is the exact inverse on this document.
    let back = replace_text(&out.to_string(), "did:btcr2:x1abc", "did:btcr2:_").expect("replaces");
    assert_eq!(back, v);
}

/// A replacement that makes two member names of one object equal would
/// collapse them in a parsed value, so the substituted text is refused as
/// `INVALID_DID_DOCUMENT`, naming the repeated member (RFC 8785 §3.1). A
/// replacement that makes no names equal still succeeds.
#[test]
fn placeholder_substitution_that_repeats_a_member_is_invalid_did_document() {
    let v = json!({"a": {"did:btcr2:_": 1, "did:btcr2:k1x": 2}});
    match replace_text(&v.to_string(), "did:btcr2:_", "did:btcr2:k1x") {
        Err(e) if e.code() == ErrorCode::InvalidDidDocument => {
            let detail = e.detail();
            assert!(detail.contains("`/a/did:btcr2:k1x`"), "{detail}");
        }
        other => panic!("expected INVALID_DID_DOCUMENT, got {other:?}"),
    }
    let out =
        replace_text(&v.to_string(), "did:btcr2:_", "did:btcr2:k1y").expect("no names collide");
    assert_eq!(out, json!({"a": {"did:btcr2:k1y": 1, "did:btcr2:k1x": 2}}));
}

/// RFC 8785 §3.1 and §5: document text that repeats a member name is
/// refused by each text parser as `INVALID_DID_DOCUMENT`, naming the
/// repeated member; the same text without the repeat parses, and text that
/// is not JSON keeps its parse error.
#[test]
fn document_text_with_a_repeated_member_is_invalid_did_document() {
    let resolved = valid_resolved_doc_json().to_string();
    let genesis = genesis_with_placeholder_in_an_endpoint().to_string();
    let repeat_id = |text: &str| {
        let out = text.replacen('{', r#"{"id":"did:btcr2:_","#, 1);
        assert_ne!(out, text, "the repeat was inserted");
        out
    };
    let (resolved_repeat, genesis_repeat) = (repeat_id(&resolved), repeat_id(&genesis));

    type Parse<'a> = &'a dyn Fn(&str) -> Result<(), Btcr2Error>;
    let parsers: [(&str, &str, &str, Parse); 3] = [
        ("Document", &resolved, &resolved_repeat, &|t| {
            Document::from_json_string(t).map(drop)
        }),
        ("InitialDocument", &resolved, &resolved_repeat, &|t| {
            InitialDocument::from_json_string(t).map(drop)
        }),
        ("IntermediateDocument", &genesis, &genesis_repeat, &|t| {
            IntermediateDocument::from_json_string(t, Network::Regtest).map(drop)
        }),
    ];
    for (label, valid, repeated, parse) in parsers {
        parse(valid).unwrap_or_else(|e| panic!("{label}: the control parses: {e}"));
        let err = parse(repeated).expect_err(label);
        let details = err.problem_details();
        assert_eq!(
            details["type"], "https://www.w3.org/ns/did#INVALID_DID_DOCUMENT",
            "{label}"
        );
        assert_eq!(err.code(), ErrorCode::InvalidDidDocument, "{label}");
        assert!(err.detail().contains("`/id`"), "{label}: {err:?}");
        let not_json = parse("{").expect_err(label);
        assert_eq!(not_json.code(), ErrorCode::InvalidDidDocument, "{label}");
        assert!(
            cause_of::<serde_json::Error>(&not_json).is_some(),
            "{label}: the JSON parse error is the source: {not_json:?}"
        );
    }
}

/// DID Core 1.1 §3.2.1 / RFC 3986 §5.2 with the DID as the base: fragment
/// and query references append; path references (with or without a
/// leading `/`, `./` or `../`) become `<did>/` + the dot-normalised path,
/// so no reference can climb above the DID; a reference with a scheme of
/// its own (RFC 3986 §3.1, any case) is returned unchanged (and is never
/// parsed, so a foreign DID passes through as-is). A `:` after a `/`, `?`
/// or `#`, or in a `./`-prefixed first segment, starts no scheme.
#[test]
fn absolutize_did_url_resolves_relative_references_against_the_document_id() {
    let (base, _vm_id, _initial, _document) = source_documents();
    let did = base.encode().to_owned();
    let foreign = "did:btcr2:x1qother#key-0".to_owned();
    let absolute = [
        "urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66",
        "https://example.com/beacon#p2wpkh",
        "DID:btcr2:x1qother#key-0",
        "Urn:x",
        "a+b-c.9:rest",
    ];
    let mut table: Vec<(String, String)> = vec![
        ("#key-0".into(), format!("{did}#key-0")),
        ("?versionId=2".into(), format!("{did}?versionId=2")),
        ("/path".into(), format!("{did}/path")),
        ("key-1".into(), format!("{did}/key-1")),
        ("./key-1".into(), format!("{did}/key-1")),
        ("../key-1".into(), format!("{did}/key-1")),
        ("../../key-1".into(), format!("{did}/key-1")),
        ("a/./b/../c?x=1#f".into(), format!("{did}/a/c?x=1#f")),
        ("".into(), did.clone()),
        (format!("{did}#key-0"), format!("{did}#key-0")),
        (foreign.clone(), foreign),
        ("./a:b".into(), format!("{did}/a:b")),
        ("a/b:c".into(), format!("{did}/a/b:c")),
        ("#x:y".into(), format!("{did}#x:y")),
        ("?q=a:b".into(), format!("{did}?q=a:b")),
    ];
    table.extend(absolute.map(|uri| (uri.to_owned(), uri.to_owned())));
    for (reference, expected) in table {
        assert_eq!(
            absolutize_did_url(&reference, &base),
            expected,
            "{reference:?}"
        );
    }
}

/// RFC 3986 §5.4.2's two worked examples for `remove_dot_segments`, plus
/// the two shapes that matter for a DID base: a leading `/../` cannot pop
/// below the root, and a trailing `/..` leaves the trailing slash.
#[test]
fn remove_dot_segments_matches_rfc_3986_examples() {
    assert_eq!(remove_dot_segments("/a/b/c/./../../g"), "/a/g");
    assert_eq!(remove_dot_segments("mid/content=5/../6"), "mid/6");
    assert_eq!(remove_dot_segments("/../key-1"), "/key-1");
    assert_eq!(remove_dot_segments("/a/b/.."), "/a/");
}

/// Each rule of RFC 3986 §5.2.4 on its own, and a path of many segments: a
/// document may hold one as long as its size bound allows.
#[test]
fn remove_dot_segments_applies_each_rule() {
    for (rule, path, expected) in [
        ("A", "../a", "a"),
        ("A", "./a", "a"),
        ("B", "/a/./b", "/a/b"),
        ("B", "/a/.", "/a/"),
        ("C", "/a/../b", "/b"),
        ("C", "/a/..", "/"),
        ("D", ".", ""),
        ("D", "..", ""),
        ("E", "/.a/..b//c", "/.a/..b//c"),
        ("E", "é/ü", "é/ü"),
    ] {
        assert_eq!(remove_dot_segments(path), expected, "{rule}: {path}");
    }

    let many = 50_000;
    assert_eq!(remove_dot_segments(&"/a".repeat(many)), "/a".repeat(many));
    assert_eq!(
        remove_dot_segments(&format!("{}/b", "/a/..".repeat(many))),
        "/b"
    );
    assert_eq!(
        remove_dot_segments(&format!("{}/b", "/.".repeat(many))),
        "/b"
    );
}
