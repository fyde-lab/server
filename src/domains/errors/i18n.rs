use unic_langid::LanguageIdentifier;

use super::ErrorCode;

/// Returns `code`'s user-facing message translated into `language` (matched
/// on its primary language subtag, e.g. `"en"`, `"fr"`, ignoring any
/// region/script — see [`crate::domains::users::User::language`]). Falls
/// back to English for a language without a translation table below, rather
/// than failing or returning an empty string.
pub fn localize(code: &ErrorCode, language: &LanguageIdentifier) -> String {
    match language.language.as_str() {
        "fr" => localize_fr(code),
        "de" => localize_de(code),
        "es" => localize_es(code),
        "pt" => localize_pt(code),
        "ja" => localize_ja(code),
        _ => localize_en(code),
    }
}

fn localize_en(code: &ErrorCode) -> String {
    match code {
        ErrorCode::MissingField => "this field is required".to_string(),
        ErrorCode::StringTooLong => "this value is too long".to_string(),
        ErrorCode::StringTooShort => "this value is too short".to_string(),
        ErrorCode::OutOfRange => "this value is out of the allowed range".to_string(),
        ErrorCode::InvalidCharacter => {
            "this value contains a character that isn't allowed here".to_string()
        }
        ErrorCode::InvalidFormat => "this value isn't in the expected format".to_string(),
        ErrorCode::InvalidPassword => "this password isn't allowed".to_string(),
        ErrorCode::Custom(code) => format!("invalid value ({code})"),
    }
}

fn localize_fr(code: &ErrorCode) -> String {
    match code {
        ErrorCode::MissingField => "ce champ est requis".to_string(),
        ErrorCode::StringTooLong => "cette valeur est trop longue".to_string(),
        ErrorCode::StringTooShort => "cette valeur est trop courte".to_string(),
        ErrorCode::OutOfRange => "cette valeur est hors de la plage autorisée".to_string(),
        ErrorCode::InvalidCharacter => {
            "cette valeur contient un caractère qui n'est pas autorisé ici".to_string()
        }
        ErrorCode::InvalidFormat => "cette valeur n'est pas dans le format attendu".to_string(),
        ErrorCode::InvalidPassword => "ce mot de passe n'est pas autorisé".to_string(),
        ErrorCode::Custom(code) => format!("valeur invalide ({code})"),
    }
}

fn localize_de(code: &ErrorCode) -> String {
    match code {
        ErrorCode::MissingField => "dieses Feld ist erforderlich".to_string(),
        ErrorCode::StringTooLong => "dieser Wert ist zu lang".to_string(),
        ErrorCode::StringTooShort => "dieser Wert ist zu kurz".to_string(),
        ErrorCode::OutOfRange => "dieser Wert liegt außerhalb des zulässigen Bereichs".to_string(),
        ErrorCode::InvalidCharacter => {
            "dieser Wert enthält ein hier nicht erlaubtes Zeichen".to_string()
        }
        ErrorCode::InvalidFormat => "dieser Wert hat nicht das erwartete Format".to_string(),
        ErrorCode::InvalidPassword => "dieses Passwort ist nicht zulässig".to_string(),
        ErrorCode::Custom(code) => format!("ungültiger Wert ({code})"),
    }
}

fn localize_es(code: &ErrorCode) -> String {
    match code {
        ErrorCode::MissingField => "este campo es obligatorio".to_string(),
        ErrorCode::StringTooLong => "este valor es demasiado largo".to_string(),
        ErrorCode::StringTooShort => "este valor es demasiado corto".to_string(),
        ErrorCode::OutOfRange => "este valor está fuera del rango permitido".to_string(),
        ErrorCode::InvalidCharacter => {
            "este valor contiene un carácter no permitido aquí".to_string()
        }
        ErrorCode::InvalidFormat => "este valor no tiene el formato esperado".to_string(),
        ErrorCode::InvalidPassword => "esta contraseña no está permitida".to_string(),
        ErrorCode::Custom(code) => format!("valor no válido ({code})"),
    }
}

fn localize_pt(code: &ErrorCode) -> String {
    match code {
        ErrorCode::MissingField => "este campo é obrigatório".to_string(),
        ErrorCode::StringTooLong => "este valor é muito longo".to_string(),
        ErrorCode::StringTooShort => "este valor é muito curto".to_string(),
        ErrorCode::OutOfRange => "este valor está fora do intervalo permitido".to_string(),
        ErrorCode::InvalidCharacter => {
            "este valor contém um caractere não permitido aqui".to_string()
        }
        ErrorCode::InvalidFormat => "este valor não está no formato esperado".to_string(),
        ErrorCode::InvalidPassword => "esta senha não é permitida".to_string(),
        ErrorCode::Custom(code) => format!("valor inválido ({code})"),
    }
}

fn localize_ja(code: &ErrorCode) -> String {
    match code {
        ErrorCode::MissingField => "この項目は必須です".to_string(),
        ErrorCode::StringTooLong => "この値は長すぎます".to_string(),
        ErrorCode::StringTooShort => "この値は短すぎます".to_string(),
        ErrorCode::OutOfRange => "この値は許容範囲外です".to_string(),
        ErrorCode::InvalidCharacter => "この値には使用できない文字が含まれています".to_string(),
        ErrorCode::InvalidFormat => "この値は想定された形式ではありません".to_string(),
        ErrorCode::InvalidPassword => "このパスワードは使用できません".to_string(),
        ErrorCode::Custom(code) => format!("無効な値です ({code})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn falls_back_to_english_for_an_unsupported_language() {
        assert_eq!(
            localize(&ErrorCode::MissingField, &"xx".parse().unwrap()),
            localize_en(&ErrorCode::MissingField)
        );
    }

    #[test]
    fn localizes_into_each_supported_language() {
        for language in ["en", "fr", "de", "es", "pt", "ja"] {
            let language: LanguageIdentifier = language.parse().unwrap();
            for code in [
                ErrorCode::MissingField,
                ErrorCode::StringTooLong,
                ErrorCode::StringTooShort,
                ErrorCode::OutOfRange,
                ErrorCode::InvalidCharacter,
                ErrorCode::InvalidFormat,
                ErrorCode::InvalidPassword,
                ErrorCode::Custom("some_code".to_string()),
            ] {
                assert!(!localize(&code, &language).is_empty());
            }
        }
    }

    #[test]
    fn includes_the_raw_code_in_a_custom_code_message() {
        let code = ErrorCode::Custom("some_code".to_string());

        for language in ["en", "fr", "de", "es", "pt", "ja"] {
            let language: LanguageIdentifier = language.parse().unwrap();
            assert!(localize(&code, &language).contains("some_code"));
        }
    }
}
