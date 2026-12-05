//! The footer notice's data: a vendored copy of `@meddleware/design-tokens` `notice.json` (`tokens/notice.json`, refreshed and
//! checked by `page/scripts/sync-tokens.mjs`). It holds the rights marks' geometry, labels and documents, the named statements,
//! the operating company's particulars and its contact addresses, so this renderer and the Vue sites' `CopyrightLine` and
//! `TradingDisclosure` draw one notice. Parsed once, at first use.

use std::sync::OnceLock;

use serde::Deserialize;

/// The vendored file, as published by the design-tokens package.
pub const NOTICE_JSON: &str = include_str!("../tokens/notice.json");

/// The whole notice file (`$comment` and `version` are not read).
#[derive(Debug, Clone, Deserialize)]
pub struct Notice {
    /// The three rights marks.
    pub symbols: Symbols,
    /// The named rights sentences.
    pub statements: Statements,
    /// The operating company.
    pub entity: Entity,
    /// Its role addresses.
    pub contacts: Contacts,
}

/// The three rights marks: the © sign is a text glyph; the copyleft and Kopimi marks are drawn.
#[derive(Debug, Clone, Deserialize)]
pub struct Symbols {
    /// ©.
    pub copyright: GlyphMark,
    /// The reversed C in a circle.
    pub copyleft: DrawnMark,
    /// The Kopimi triangle.
    pub kopimi: DrawnMark,
}

/// A mark that is a single character.
#[derive(Debug, Clone, Deserialize)]
pub struct GlyphMark {
    /// The link's accessible name.
    pub label: String,
    /// The legal document it links to, a file name under the legal base.
    pub document: String,
    /// The character.
    pub glyph: String,
}

/// A mark drawn as an inline SVG.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DrawnMark {
    /// The link's accessible name.
    pub label: String,
    /// The legal document it links to, a file name under the legal base.
    pub document: String,
    /// The SVG viewBox.
    pub view_box: String,
    /// The outline: a circle or a path.
    pub outline: Outline,
    /// The letter inside the outline.
    pub letter: Letter,
}

/// The outline of a drawn mark.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Outline {
    /// A circle (copyleft).
    Circle {
        /// Centre x.
        cx: f64,
        /// Centre y.
        cy: f64,
        /// Radius.
        r: f64,
    },
    /// A path (the Kopimi triangle).
    Path {
        /// The path data.
        d: String,
    },
}

/// The letter drawn inside a mark.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Letter {
    /// The character.
    pub glyph: String,
    /// Its x position (negative when mirrored).
    pub x: f64,
    /// Its y position.
    pub y: f64,
    /// Its font size, in viewBox units.
    pub font_size: f64,
    /// The SVG `dominant-baseline`.
    pub baseline: String,
    /// Whether it is mirrored (the copyleft C).
    pub mirror: bool,
}

/// The named rights sentences.
#[derive(Debug, Clone, Deserialize)]
pub struct Statements {
    /// "All rights reserved."
    pub all: String,
    /// "No rights reserved."
    pub none: String,
    /// "All jams preserved."
    pub jam: String,
}

/// The operating company's particulars, as a website must show them.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entity {
    /// The name the business trades under ("Meddleware").
    pub trading_name: String,
    /// The registered name ("Meddleware Ltd").
    pub name: String,
    /// The legal form.
    pub form: String,
    /// The part of the UK it is registered in.
    pub registered_in: String,
    /// The registered number.
    pub number: String,
    /// The registered office, on one line.
    pub office: String,
    /// The disclosure sentence the Vue sites show.
    pub disclosure: String,
}

/// The role addresses.
#[derive(Debug, Clone, Deserialize)]
pub struct Contacts {
    /// General enquiries.
    pub general: String,
    /// Data-protection requests.
    pub privacy: String,
    /// Reports of abuse and unlawful content.
    pub abuse: String,
    /// Accessibility problems.
    pub accessibility: String,
    /// Complaints.
    pub complaints: String,
    /// Security reports.
    pub security: String,
}

/// The parsed notice. The file is vendored and checked by the tests below, so a parse failure is a build mistake, not input.
pub fn notice() -> &'static Notice {
    /// The notice, parsed on the first call.
    static NOTICE: OnceLock<Notice> = OnceLock::new();
    NOTICE
        .get_or_init(|| serde_json::from_str(NOTICE_JSON).expect("tokens/notice.json is the design-tokens notice file"))
}

/// The operator of a site: who runs it, as the trading disclosure and the instance description name it (workspace
/// docs/legal L-CO-1, L-CO-2). Built from `notice.json` for the platform's own deployment, or from an operator's own settings.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Operator {
    /// The registered (or legal) name.
    pub name: String,
    /// The name it trades under, when that differs.
    pub trading_name: Option<String>,
    /// Where it is registered ("England and Wales").
    pub registered_in: Option<String>,
    /// The registered number.
    pub number: Option<String>,
    /// The registered office or geographic address, on one line.
    pub office: String,
    /// The contact email address.
    pub contact: String,
    /// The address for reports of abuse and unlawful content.
    pub abuse: Option<String>,
    /// The VAT number, once registered.
    pub vat_number: Option<String>,
}

impl Operator {
    /// The platform's own operator, from `notice.json`.
    pub fn from_notice() -> Self {
        let n = notice();
        Self {
            name: n.entity.name.clone(),
            trading_name: Some(n.entity.trading_name.clone()),
            registered_in: Some(n.entity.registered_in.clone()),
            number: Some(n.entity.number.clone()),
            office: n.entity.office.clone(),
            contact: n.contacts.general.clone(),
            abuse: Some(n.contacts.abuse.clone()),
            vat_number: None,
        }
    }

    /// The disclosure sentence, in `notice.json`'s wording: "<trading name> is a trading name of <name>, registered in <place>,
    /// company no. <number>. Registered office: <office>." A part that is not set is left out (without a number, the office is
    /// an "Address").
    pub fn disclosure(&self) -> String {
        // Who: the trading name beside the registered name, or the name alone.
        let mut s = match &self.trading_name {
            Some(t) if t != &self.name => format!("{t} is a trading name of {}", self.name),
            _ => self.name.clone(),
        };
        if let Some(r) = &self.registered_in {
            s.push_str(&format!(", registered in {r}"));
        }
        if let Some(n) = &self.number {
            s.push_str(&format!(", company no. {n}"));
        }
        // A registered company has a registered office; anyone else gives a geographic address.
        let label = if self.number.is_some() { "Registered office" } else { "Address" };
        s.push_str(&format!(". {label}: {}.", self.office));
        if let Some(v) = &self.vat_number {
            s.push_str(&format!(" VAT no. {v}."));
        }
        s
    }
}

/// The notice data parses, and the disclosure built from it matches its sentence.
#[cfg(test)]
mod tests {
    use super::*;

    /// The vendored file parses, and the marks are the ones the Vue component draws.
    #[test]
    fn the_vendored_notice_parses() {
        let n = notice();
        assert_eq!(n.symbols.copyright.glyph, "©");
        assert!(matches!(&n.symbols.kopimi.outline, Outline::Path { d } if d == "M12 4L22 23H2Z"));
        assert!(matches!(n.symbols.copyleft.outline, Outline::Circle { .. }));
        assert!(n.symbols.copyleft.letter.mirror);
        assert_eq!(n.statements.jam, "All jams preserved.");
    }

    /// The sentence built from the particulars is word for word the one the Vue sites show, so the two cannot drift.
    #[test]
    fn the_operator_disclosure_matches_the_notice_sentence() {
        assert_eq!(Operator::from_notice().disclosure(), notice().entity.disclosure);
    }

    /// Another operator with no trading name, number or place: the name and the address only; a VAT number is appended.
    #[test]
    fn a_plain_operator_names_itself_and_its_address() {
        let o = Operator {
            name: "Example Co-op".into(),
            trading_name: None,
            registered_in: None,
            number: None,
            office: "1 High Street, Leeds LS1 1AA".into(),
            contact: "hello@example.org".into(),
            abuse: None,
            vat_number: Some("GB123456789".into()),
        };
        assert_eq!(o.disclosure(), "Example Co-op. Address: 1 High Street, Leeds LS1 1AA. VAT no. GB123456789.");
    }
}
