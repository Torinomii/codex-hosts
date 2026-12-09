use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::PathBuf;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, Visitor};

#[derive(Deserialize)]
struct Language {
    locale: String,
    display_name: String,
    #[serde(deserialize_with = "unique_strings")]
    strings: BTreeMap<String, String>,
}

fn unique_strings<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    struct UniqueStrings;

    impl<'de> Visitor<'de> for UniqueStrings {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an object with unique translation keys")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut strings = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, String>()? {
                if strings.contains_key(&key) {
                    return Err(de::Error::custom(format_args!(
                        "duplicate translation key {key:?}"
                    )));
                }
                strings.insert(key, value);
            }
            Ok(strings)
        }
    }

    deserializer.deserialize_map(UniqueStrings)
}

fn main() {
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=languages");
    println!("cargo:rerun-if-changed=assets/icon.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new()
            .set_icon("assets/icon.ico")
            .compile()
            .expect("cannot embed Windows application icon and version information");
    }

    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let language_dir = manifest.join("languages");
    let mut paths = fs::read_dir(&language_dir)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", language_dir.display()))
        .map(|entry| entry.expect("language directory entry").path())
        .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("json"))
        .collect::<Vec<_>>();
    paths.sort();
    assert!(
        !paths.is_empty(),
        "languages must contain at least one JSON file"
    );

    let mut generated = String::from("pub static EMBEDDED_LANGUAGES: &[EmbeddedLanguage] = &[\n");
    let mut reference_keys: Option<BTreeSet<String>> = None;
    let mut locales = BTreeSet::new();
    let mut has_english = false;

    for path in paths {
        let contents = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        let Language {
            locale,
            display_name,
            strings,
        } = serde_json::from_str(&contents)
            .unwrap_or_else(|error| panic!("invalid JSON in {}: {error}", path.display()));
        assert!(
            !locale.trim().is_empty(),
            "{} has no locale",
            path.display()
        );
        assert!(
            !display_name.trim().is_empty(),
            "{} has no display_name",
            path.display()
        );
        assert!(
            locales.insert(locale.to_ascii_lowercase()),
            "duplicate locale {locale}"
        );
        has_english |= locale.eq_ignore_ascii_case("en");
        let keys = strings.keys().cloned().collect::<BTreeSet<_>>();
        assert!(
            !keys.is_empty(),
            "{} has no translated strings",
            path.display()
        );
        if let Some(reference) = &reference_keys {
            assert_eq!(
                reference,
                &keys,
                "{} does not have exactly the same keys as the first language file",
                path.display()
            );
        } else {
            reference_keys = Some(keys);
        }
        for (key, translated) in strings {
            assert!(
                !translated.is_empty(),
                "{} contains an empty value for {key}",
                path.display()
            );
        }

        generated.push_str(&format!(
            "    EmbeddedLanguage {{ locale: {locale:?}, display_name: {display_name:?}, json: {contents:?} }},\n"
        ));
    }
    assert!(
        has_english,
        "languages/en.json is required as the stable fallback"
    );
    generated.push_str("];\n");

    let output = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("languages.rs");
    fs::write(&output, generated)
        .unwrap_or_else(|error| panic!("cannot write {}: {error}", output.display()));
}
