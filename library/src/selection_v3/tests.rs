use super::*;
use std::path::Path;

fn data(name: &Value) -> Vec<u8> {
    std::fs::read(
        crate::test_manifest_dir()
            .join("testdata/selection-v3")
            .join(name.as_str().expect("fixture path")),
    )
    .unwrap()
}
fn doc(name: &Value) -> Result<Value> {
    if name.is_null() {
        Ok(Value::Null)
    } else {
        parse(&data(name), wire::CONTROL, false)
    }
}
fn corpus_case(op: &str, args: &Value) -> Result<&'static str> {
    let now = args["now"].as_u64().unwrap();
    let pin = data(&args["pin"]);
    let root = &args["previous"];
    let previous = if !root.is_null() {
        Some(Authority::verify(
            &doc(&root["delegation"])?,
            &doc(&root["trust"])?,
            &pin,
            1,
            true,
            now,
            None,
            &[],
            None,
            false,
        )?)
    } else {
        None
    };
    let mut observed = Vec::new();
    if let Some(bundles) = args["observed"].as_array() {
        for path in bundles {
            observed.push(verify_trust(&pin, 1, &doc(path)?, true)?);
        }
    }
    let release = doc(&args["expected_release"])?;
    let authority = Authority::verify(
        &doc(&args["delegation"])?,
        &doc(&args["trust"])?,
        &pin,
        1,
        !args["production"].as_bool().unwrap_or(false),
        now,
        previous.as_ref(),
        &observed,
        (!release.is_null()).then_some(&release),
        args["live"].as_bool().unwrap_or(false),
    )?;
    let limit = args["native_limit"].as_u64().unwrap_or(512 << 20);
    match op {
        "authority" => Ok("accept"),
        "statement" => verify_statement(&doc(&args["statement"])?, &authority, now, limit, true)
            .map(|_| "accept"),
        "selection" => {
            let body = doc(&args["request"])?;
            shape("check-request", &body)?;
            let effective = now.max(args["floor"].as_u64().unwrap_or(0));
            let checked = Selection::verify(
                &doc(&args["selection"])?,
                &doc(&args["statement"])?,
                &authority,
                &body["request"],
                effective,
                limit,
                args["online"].as_bool().unwrap_or(true),
            )?;
            checked.status(effective)
        }
        _ => unreachable!(),
    }
}
#[test]
fn verifies_authority_artifact_and_selection_corpus() {
    let manifest: Value =
        serde_json::from_slice(include_bytes!("../../testdata/selection-v3/manifest.json"))
            .unwrap();
    let mut failures = Vec::new();
    let mut count = 0;
    for case in manifest["cases"].as_array().unwrap() {
        let op = case["operation"].as_str().unwrap();
        if !matches!(op, "authority" | "statement" | "selection") {
            continue;
        }
        count += 1;
        let actual = corpus_case(op, &case["inputs"]).unwrap_or_else(|e| e.0);
        if case["expected"] != actual {
            failures.push(format!(
                "{} expected {}, got {actual}",
                case["id"], case["expected"]
            ));
        }
    }
    assert_eq!(count, 139);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn activation_patch_groups_are_optional_and_bounded() {
    use serde_json::json;

    for kind in ["activation-request", "activation-response"] {
        let legacy = doc(&json!(format!("admin/{kind}.json"))).unwrap();
        shape(kind, &legacy).unwrap();
        let mut body = legacy.clone();
        body["patch_groups"] = json!(["second", "first", "second"]);
        shape(kind, &body).unwrap();
        for key in legacy.as_object().unwrap().keys() {
            let mut missing = body.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(shape(kind, &missing).is_err(), "{kind} missing {key}");
        }
        let mut unknown = legacy.clone();
        unknown["groups"] = body["patch_groups"].clone();
        assert!(shape(kind, &unknown).is_err());

        for groups in [json!(vec!["a"; 10]), json!(["é".repeat(32768)])] {
            body["patch_groups"] = groups;
            shape(kind, &body).unwrap();
        }
        for invalid in [
            json!(null),
            json!("one"),
            json!([]),
            json!([1]),
            json!([""]),
            json!(["line\nbreak"]),
            json!(vec!["a"; 11]),
            json!(["é".repeat(32769)]),
        ] {
            body["patch_groups"] = invalid;
            assert!(
                shape(kind, &body).is_err(),
                "{kind} accepted invalid groups"
            );
        }
    }
}

#[test]
fn verifies_device_boundaries_and_installation_proofs() {
    let manifest: Value =
        serde_json::from_slice(include_bytes!("../../testdata/selection-v3/manifest.json"))
            .unwrap();
    let mut failures = Vec::new();
    let mut count = 0;
    for case in manifest["cases"].as_array().unwrap() {
        let input = &case["inputs"];
        let op = case["operation"].as_str().unwrap();
        let eligible = matches!(op, "challenge-context" | "proof" | "redemption-response")
            || (op == "body"
                && matches!(
                    input["kind"].as_str(),
                    Some(
                        "check-response"
                            | "authority-response"
                            | "authority-request"
                            | "check-request"
                            | "challenge-request"
                            | "challenge-response"
                            | "redemption-request"
                            | "enrollment-response"
                            | "key-response"
                    )
                ));
        // Single-use challenge consumption is enforced at redemption by the service.
        if !eligible || input["consumed"] == true {
            continue;
        }
        count += 1;
        let result = (|| -> Result<()> {
            let now = input["now"].as_u64().unwrap_or(0);
            match op {
                "body" => device_body(string(&input["kind"])?, &data(&input["body"])).map(|_| ()),
                "challenge-context" => challenge::verify_challenge(
                    &doc(&input["response"])?,
                    &doc(&input["request"])?,
                    string(&input["audience"])?,
                    string(&input["binding_revision"])?,
                    now,
                )
                .map(|_| ()),
                "proof" => challenge::verify_proof(
                    &doc(&input["redemption"])?,
                    &doc(&input["challenge"])?,
                    &unb64(&doc(&input["public"])?, 65, false)?,
                    now,
                ),
                "redemption-response" => challenge::verify_redemption(
                    &doc(&input["response"])?,
                    &doc(&input["challenge"])?,
                    &input["statement_sha256"],
                ),
                _ => unreachable!(),
            }
        })();
        let actual = result.map(|_| "accept").unwrap_or_else(|e| e.0);
        if case["expected"] != actual {
            failures.push(format!(
                "{} expected {}, got {actual}",
                case["id"], case["expected"]
            ));
        }
    }
    assert!(count >= 27);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
