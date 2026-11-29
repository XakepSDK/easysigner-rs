//! My documents (docs/documents.md): every document signed with one of the saved keys, as its
//! newest copy. The store is the phone's (`kzsigner_ffi::DocStore`), in the data folder.

use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::{self, RichText};
use kzsigner_ffi::{DocStatus, Kept, SavedDoc};

use super::text::{self, t, tf};
use super::ui::{self, Tone};
use super::{App, CheckState, Msg, Screen};
use crate::icons::{self, Icon};

/// "Иванов А." from "ИВАНОВ АЛИБЕК СЕРИКОВИЧ": the surname, then the first initial.
pub fn short_name(full: &str) -> String {
    let mut words = full.split_whitespace();
    let Some(surname) = words.next() else {
        return String::new();
    };
    let cap = |w: &str| {
        let mut c = w.chars();
        c.next().map_or_else(String::new, |f| {
            f.to_uppercase().collect::<String>() + &c.as_str().to_lowercase()
        })
    };
    match words.next().and_then(|w| w.chars().next()) {
        Some(i) => format!("{} {}.", cap(surname), i.to_uppercase()),
        None => cap(surname),
    }
}

/// Who signed, up to three names and "+N".
pub fn who_signed(d: &SavedDoc) -> String {
    let mut s: Vec<String> = d
        .signers
        .iter()
        .take(3)
        .map(|s| short_name(&s.name))
        .collect();
    if d.signers.len() > 3 {
        s.push(format!("+{}", d.signers.len() - 3));
    }
    s.join(", ")
}

impl App {
    /// Reads the list again.
    pub(super) fn reload_docs(&mut self) {
        self.saved = self.docs.as_ref().map(|d| d.list()).unwrap_or_default();
    }

    /// Keeps a file signed, opened or checked here when one of the saved keys signed it.
    pub(super) fn keep(&mut self, ctx: &egui::Context, name: String, bytes: Vec<u8>) {
        let (Some(docs), Ok(vault)) = (self.docs.clone(), self.vault.clone()) else {
            return;
        };
        if self.keys.is_empty() {
            return;
        }
        self.job(ctx, move || Msg::Kept(docs.keep(vault, name, bytes)));
    }

    pub(super) fn kept(&mut self, k: Kept) {
        if matches!(k, Kept::Added { .. } | Kept::Newer { .. }) {
            self.reload_docs();
        }
    }

    /// Opens kept document `d` on the Check screen.
    fn open_saved(&mut self, ctx: &egui::Context, d: &SavedDoc) {
        let Some(bytes) = self.docs.as_ref().and_then(|s| s.file(d.id.clone())) else {
            self.reload_docs();
            return;
        };
        self.check = Some(CheckState {
            path: PathBuf::new(),
            name: d.name.clone(),
            bytes: Arc::new(bytes),
            original: None,
            original_bytes: None,
            result: None,
            details: false,
            request: 0,
            saved: Some(d.id.clone()),
            confirm_forget: false,
        });
        self.screen = Screen::Check;
        self.recheck(ctx);
    }

    /// Takes the open kept document off the list.
    pub(super) fn forget(&mut self) {
        if let (Some(docs), Some(c)) = (&self.docs, self.check.take())
            && let Some(id) = c.saved
        {
            docs.remove(id);
        }
        self.reload_docs();
        self.screen = Screen::Documents;
    }

    pub(super) fn documents_screen(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        ui.add_space(16.0);
        ui::title(ui, t("My documents"));
        if self.saved.is_empty() {
            ui.add_space(8.0);
            ui.label(ui::muted(t(
                "Documents you sign appear here. When a copy with more signatures reaches you, opened in kzsigner, it takes the old one's place.",
            )));
            return;
        }
        let mut open = None;
        for d in self.saved.clone() {
            if !d.has_file {
                // waiting for a signing in person's final copy: only the phone gets it
                continue;
            }
            // two documents may have one name: the label says when, the id which
            let label = match d.my_signed_ms {
                Some(ms) => format!("{}, {}", d.name, tf("You signed on {}", &[&text::date(ms)])),
                None => d.name.clone(),
            };
            let r = ui::card_button_id(ui, &d.id, &label, |ui| {
                ui.horizontal(|ui| {
                    icons::show(ui, Icon::File, 26.0, ui::ACCENT);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        ui.add(egui::Label::new(RichText::new(&d.name).size(17.0).strong()).wrap());
                        if let Some(ms) = d.my_signed_ms {
                            ui.label(ui::muted(tf("You signed on {}", &[&text::date(ms)])));
                        }
                        let who = who_signed(&d);
                        if !who.is_empty() {
                            ui.label(ui::muted(who));
                        }
                        let status = match d.status {
                            DocStatus::Everyone => Some((t("Everyone signed"), Tone::Good)),
                            DocStatus::InPerson => Some((t("Signing in person now"), Tone::Info)),
                            DocStatus::Waiting => {
                                Some((t("Waiting for the final copy"), Tone::Warn))
                            }
                            DocStatus::Signed => None,
                        };
                        if let Some((s, tone)) = status {
                            ui.label(RichText::new(s).color(tone.colors().1).strong());
                        }
                    });
                });
            });
            if r.clicked() {
                open = Some(d);
            }
            ui.add_space(4.0);
        }
        if let Some(d) = open {
            self.open_saved(&ctx, &d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::short_name;

    #[test]
    fn short_names() {
        assert_eq!(short_name("ИВАНОВ АЛИБЕК СЕРИКОВИЧ"), "Иванов А.");
        assert_eq!(short_name("TEST"), "Test");
        assert_eq!(short_name("  "), "");
    }
}
