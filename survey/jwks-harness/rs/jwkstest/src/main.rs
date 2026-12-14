use openidconnect::core::{CoreIdToken, CoreIdTokenVerifier, CoreJsonWebKeySet};
use openidconnect::{ClientId, IssuerUrl, Nonce};
use std::str::FromStr;

fn main() {
    let dir = std::env::args().nth(1).expect("fixtures dir");
    let tok = std::fs::read_to_string(format!("{dir}/id_token.jwt")).unwrap();
    let tok_nokid = std::fs::read_to_string(format!("{dir}/id_token_nokid.jwt")).unwrap();
    let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap()
        .filter_map(|e| e.ok()).map(|e| e.file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".json")).collect();
    names.sort();
    // extra synthetic sets
    let s0: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/S0.json")).unwrap()).unwrap();
    let rsa = s0["keys"][0].clone();
    let mut extras: Vec<(String, String)> = vec![];
    extras.push(("X-dup-kid-same-key".into(), serde_json::json!({"keys":[rsa.clone(), rsa.clone()]}).to_string()));
    let mut nokid = rsa.clone(); nokid.as_object_mut().unwrap().remove("kid");
    extras.push(("X-kid-and-nokid-copy".into(), serde_json::json!({"keys":[rsa.clone(), nokid]}).to_string()));
    let mut usex = rsa.clone(); usex["use"] = "foo".into();
    extras.push(("X-use-unknown".into(), serde_json::json!({"keys":[usex]}).to_string()));
    let mut use_num = rsa.clone(); use_num["use"] = 5.into();
    extras.push(("X-use-nonstring".into(), serde_json::json!({"keys":[use_num]}).to_string()));
    let mut x5c = rsa.clone(); x5c["x5c"] = serde_json::json!(["MIIBogus"]);
    extras.push(("X-x5c-garbage".into(), serde_json::json!({"keys":[x5c]}).to_string()));
    let mut kidnum = rsa.clone(); kidnum["kid"] = 7.into();
    extras.push(("X-kid-number".into(), serde_json::json!({"keys":[kidnum, rsa.clone()]}).to_string()));
    extras.push(("X-keys-not-array".into(), r#"{"keys":{}}"#.into()));
    extras.push(("X-key-not-object".into(), serde_json::json!({"keys":["str", rsa.clone()]}).to_string()));

    let mut all: Vec<(String, String)> = names.iter()
        .map(|n| (n.clone(), std::fs::read_to_string(format!("{dir}/{n}")).unwrap())).collect();
    all.extend(extras);
    for (name, body) in all {
        let jwks: CoreJsonWebKeySet = match serde_json::from_str(&body) {
            Ok(j) => j,
            Err(e) => { println!("{name}: SET PARSE ERROR: {e}"); continue; }
        };
        let v = serde_json::to_value(&jwks).unwrap();
        let kept: Vec<String> = v["keys"].as_array().unwrap().iter()
            .map(|k| format!("{}/{}", k["kid"].as_str().unwrap_or("-"), k["kty"].as_str().unwrap_or("?"))).collect();
        let verifier = CoreIdTokenVerifier::new_public_client(
            ClientId::new("client-1".into()),
            IssuerUrl::new("https://issuer.example".into()).unwrap(), jwks);
        let nonce = Nonce::new("n-0S6_WzA2Mj".into());
        let r1 = CoreIdToken::from_str(tok.trim()).unwrap().claims(&verifier, &nonce).map(|_| "OK").map_err(|e| format!("{e:?}"));
        let r2 = CoreIdToken::from_str(tok_nokid.trim()).unwrap().claims(&verifier, &nonce).map(|_| "OK").map_err(|e| format!("{e:?}"));
        println!("{name}: kept={kept:?}\n    kid-token: {r1:?}\n    nokid-token: {r2:?}");
    }
}
