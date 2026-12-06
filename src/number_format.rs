//! Numbers written the way the UI language writes them, as CLDR has it:
//! "4,812" in English, "4.812" in German, "4 812" in Russian.

use std::cell::Cell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Grouping {
    separator: char,
    /// Numbers with fewer digits stay ungrouped.
    min_digits: usize,
}

const ENGLISH: Grouping = Grouping {
    separator: ',',
    min_digits: 4,
};

/// How a language writes an amount of money: CLDR's standard currency
/// pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Money {
    decimal: char,
    /// The currency symbol comes before the number.
    symbol_first: bool,
    /// Between the symbol and the number.
    space: &'static str,
}

const ENGLISH_MONEY: Money = Money {
    decimal: '.',
    symbol_first: true,
    space: "",
};

/// The bundled translations, so the language keeps a `'static` name.
const LANGUAGES: [&str; 11] = [
    "en", "da", "de", "es", "fr", "it", "ja", "nl", "ru", "tr", "zh_Hans",
];

thread_local! {
    static GROUPING: Cell<Grouping> = const { Cell::new(ENGLISH) };
    static LANGUAGE: Cell<&'static str> = const { Cell::new("en") };
}

fn grouping(language: &str) -> Grouping {
    match language {
        // Spanish groups only from five digits on.
        "es" => Grouping {
            separator: '.',
            min_digits: 5,
        },
        "da" | "de" | "it" | "nl" | "tr" => Grouping {
            separator: '.',
            min_digits: 4,
        },
        "fr" | "ru" => Grouping {
            separator: '\u{a0}',
            min_digits: 4,
        },
        _ => ENGLISH,
    }
}

fn money_format(language: &str) -> Money {
    match language {
        "da" | "de" | "es" | "fr" | "it" | "ru" => Money {
            decimal: ',',
            symbol_first: false,
            space: "\u{a0}",
        },
        "nl" => Money {
            decimal: ',',
            symbol_first: true,
            space: "\u{a0}",
        },
        "tr" => Money {
            decimal: ',',
            symbol_first: true,
            space: "",
        },
        _ => ENGLISH_MONEY,
    }
}

/// Write numbers the way `language`, a bundled translation's code, does.
pub(crate) fn set_language(language: &str) {
    GROUPING.with(|current| current.set(grouping(language)));
    let known = LANGUAGES
        .iter()
        .find(|known| **known == language)
        .copied()
        .unwrap_or("en");
    LANGUAGE.with(|current| current.set(known));
}

/// A count, such as of messages, with its digits grouped.
pub(crate) fn count(value: u64) -> String {
    let digits = value.to_string();
    let grouping = GROUPING.with(Cell::get);
    if digits.len() < grouping.min_digits {
        return digits;
    }
    let mut text = String::with_capacity(digits.len() + digits.len() / 3 * 2);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(grouping.separator);
        }
        text.push(digit);
    }
    text
}

/// A size in bytes the way the UI language writes it: "2.4 GB" in English,
/// "2,4 GB" in German, "2,4 Go" in French. Units step by 1024, and a size
/// keeps one decimal below 100 of its unit unless it's whole.
pub(crate) fn bytes(value: u64) -> String {
    let language = LANGUAGE.with(Cell::get);
    // CLDR's short digital units.
    let units: [&str; 5] = match language {
        "fr" => ["o", "ko", "Mo", "Go", "To"],
        "ru" => ["Б", "кБ", "МБ", "ГБ", "ТБ"],
        _ => ["B", "kB", "MB", "GB", "TB"],
    };
    let mut amount = value as f64;
    let mut unit = 0;
    while amount >= 1024.0 && unit < units.len() - 1 {
        amount /= 1024.0;
        unit += 1;
    }
    let tenths = (amount * 10.0).round() as u64;
    let number = if unit == 0 || amount >= 100.0 || tenths.is_multiple_of(10) {
        count(amount.round() as u64)
    } else {
        format!(
            "{}{}{}",
            count(tenths / 10),
            money_format(language).decimal,
            tenths % 10
        )
    };
    format!("{number}\u{a0}{}", units[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_are_grouped_as_the_language_writes_them() {
        set_language("en");
        assert_eq!(count(0), "0");
        assert_eq!(count(999), "999");
        assert_eq!(count(4812), "4,812");
        assert_eq!(count(1_234_567), "1,234,567");
        set_language("de");
        assert_eq!(count(1000), "1.000");
        set_language("es");
        assert_eq!(count(4812), "4812");
        assert_eq!(count(48_120), "48.120");
        set_language("ru");
        assert_eq!(count(4812), "4\u{a0}812");
        set_language("zh_Hans");
        assert_eq!(count(1_000_000), "1,000,000");
    }

    #[test]
    fn sizes_are_written_the_way_the_language_writes_them() {
        set_language("en");
        assert_eq!(bytes(512), "512\u{a0}B");
        assert_eq!(bytes(2_576_980_378), "2.4\u{a0}GB");
        assert_eq!(bytes(10 * 1024 * 1024 * 1024), "10\u{a0}GB");
        assert_eq!(bytes(150 * 1024 * 1024), "150\u{a0}MB");
        set_language("de");
        assert_eq!(bytes(2_576_980_378), "2,4\u{a0}GB");
        set_language("fr");
        assert_eq!(bytes(2_576_980_378), "2,4\u{a0}Go");
        set_language("ru");
        assert_eq!(bytes(1536), "1,5\u{a0}кБ");
        set_language("en");
    }
}
