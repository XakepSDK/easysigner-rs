//! My documents: what is kept, and when a copy replaces the kept one.

use super::inperson::{come, meeting, meeting_of, person, screen};
use super::sign::{carol, fake_nca, file, sign};
use super::*;

fn library(test: &str) -> Arc<DocStore> {
    DocStore::new(dir(test).join("documents").to_string_lossy().into())
}

fn only(l: &DocStore) -> SavedDoc {
    let v = l.list();
    assert_eq!(v.len(), 1, "{v:?}");
    v.into_iter().next().unwrap()
}

#[test]
fn keeps_what_i_signed_and_the_newer_copy_others_signed_after_me() {
    let nca = fake_nca(false);
    let g = Arc::new(SoftwareGuard::default());
    let (me, my_key) = carol("docs-me", &g);
    let (other, other_key, _) = person("docs-other", "keys/bob_gost2015_256.p12");
    let l = library("docs-lib");
    assert!(l.list().is_empty());

    let mine = sign(&me, &nca, &my_key, "Dogovor.pdf", file("pdf/plain.pdf")).unwrap();
    let Kept::Added { id } = l.keep(me.clone(), mine.name.clone(), mine.bytes.clone()) else {
        panic!()
    };
    let d = only(&l);
    assert_eq!(d.id, id);
    assert_eq!(d.name, "Dogovor-signed.pdf");
    assert_eq!(d.status, DocStatus::Signed);
    assert_eq!(d.signers.len(), 1);
    assert_eq!(d.my_signed_ms, mine.nca_time_ms);
    assert!(d.has_file);
    assert_eq!(l.file(id.clone()).unwrap(), mine.bytes);

    // the same file again (opened from a chat): nothing changes
    assert_eq!(
        l.keep(me.clone(), "copy.pdf".into(), mine.bytes.clone()),
        Kept::AlreadyKept { id: id.clone() }
    );

    // someone signs after me and sends it back: it replaces my copy, under the first name
    let both = sign(&other, &nca, &other_key, &mine.name, mine.bytes.clone()).unwrap();
    assert_eq!(
        l.keep(
            me.clone(),
            "Dogovor-signed (1).pdf".into(),
            both.bytes.clone()
        ),
        Kept::Newer { id: id.clone() }
    );
    let d = only(&l);
    assert_eq!(d.name, "Dogovor-signed.pdf");
    assert_eq!(d.signers.len(), 2);
    assert_eq!(d.my_signed_ms, mine.nca_time_ms, "still when I signed");
    assert_eq!(l.file(id.clone()).unwrap(), both.bytes);

    // my older copy, opened again, doesn't undo that
    assert_eq!(
        l.keep(me.clone(), mine.name.clone(), mine.bytes),
        Kept::AlreadyKept { id: id.clone() }
    );
    assert_eq!(l.file(id.clone()).unwrap(), both.bytes);

    // read back by a new library, as after a restart
    let again = DocStore::new(l.dir.to_string_lossy().into());
    assert_eq!(again.list(), l.list());

    l.remove(id.clone());
    assert!(l.list().is_empty());
    assert_eq!(l.file(id), None);
}

#[test]
fn others_documents_and_unsigned_files_are_not_kept() {
    let nca = fake_nca(false);
    let g = Arc::new(SoftwareGuard::default());
    let (me, _) = carol("docs-not-me", &g);
    let (other, other_key, _) = person("docs-not-other", "keys/bob_gost2015_256.p12");
    let l = library("docs-not-lib");
    let theirs = sign(&other, &nca, &other_key, "Akt.pdf", file("pdf/plain.pdf")).unwrap();
    assert_eq!(l.keep(me.clone(), theirs.name, theirs.bytes), Kept::NotMine);
    assert_eq!(
        l.keep(me.clone(), "plain.pdf".into(), file("pdf/plain.pdf")),
        Kept::NotMine
    );
    assert_eq!(
        l.keep(me, "x.txt".into(), b"just text".to_vec()),
        Kept::NotMine
    );
    assert!(l.list().is_empty());
}

#[test]
fn a_cms_and_an_xml_are_kept_the_same_way() {
    let nca = fake_nca(false);
    let g = Arc::new(SoftwareGuard::default());
    let (me, my_key) = carol("docs-kinds", &g);
    let (other, other_key, _) = person("docs-kinds-other", "keys/bob_gost2015_256.p12");
    let l = library("docs-kinds-lib");

    let cms = sign(&me, &nca, &my_key, "Akt.docx", b"not really Word".to_vec()).unwrap();
    let Kept::Added { id: cms_id } = l.keep(me.clone(), cms.name.clone(), cms.bytes.clone()) else {
        panic!()
    };
    let joined = sign(&other, &nca, &other_key, &cms.name, cms.bytes).unwrap();
    assert!(joined.joined);
    assert_eq!(
        l.keep(me.clone(), joined.name, joined.bytes),
        Kept::Newer { id: cms_id }
    );

    let xml = sign(&me, &nca, &my_key, "act.xml", file("app/act.xml")).unwrap();
    assert!(matches!(
        l.keep(me.clone(), xml.name.clone(), xml.bytes.clone()),
        Kept::Added { .. }
    ));
    let xml2 = sign(&other, &nca, &other_key, &xml.name, xml.bytes).unwrap();
    assert!(matches!(
        l.keep(me.clone(), xml2.name, xml2.bytes),
        Kept::Newer { .. }
    ));
    let v = l.list();
    assert_eq!(v.len(), 2);
    assert!(v.iter().all(|d| d.signers.len() == 2), "{v:?}");
}

#[test]
fn copies_signed_apart_stay_two_rows() {
    let nca = fake_nca(false);
    let g = Arc::new(SoftwareGuard::default());
    let (me, my_key) = carol("docs-apart", &g);
    let (b, b_key, _) = person("docs-apart-b", "keys/bob_gost2015_256.p12");
    let (c, c_key, _) = person("docs-apart-c", "keys/alice_gost2015_256.p12");
    let l = library("docs-apart-lib");
    let cms = sign(&me, &nca, &my_key, "Akt.docx", b"text".to_vec()).unwrap();
    l.keep(me.clone(), cms.name.clone(), cms.bytes.clone());
    // two people co-sign my .cms each on their own
    let with_b = sign(&b, &nca, &b_key, &cms.name, cms.bytes.clone()).unwrap();
    let with_c = sign(&c, &nca, &c_key, &cms.name, cms.bytes).unwrap();
    assert!(matches!(
        l.keep(me.clone(), with_b.name, with_b.bytes),
        Kept::Newer { .. }
    ));
    assert!(matches!(
        l.keep(me.clone(), with_c.name, with_c.bytes.clone()),
        Kept::Added { .. }
    ));
    assert_eq!(l.list().len(), 2);
    // then the second co-signer's copy gets a third signature: it replaces that row only (the
    // first row has a signature of the same person this copy doesn't: each is made anew)
    let all = sign(&b, &nca, &b_key, "Akt.docx.cms", with_c.bytes).unwrap();
    let k = l.keep(me, all.name, all.bytes);
    assert!(matches!(k, Kept::Newer { .. }), "{k:?}");
    let mut n: Vec<usize> = l.list().iter().map(|d| d.signers.len()).collect();
    n.sort_unstable();
    assert_eq!(n, [2, 3]);
}

#[test]
fn a_changed_copy_never_replaces_a_good_one() {
    let nca = fake_nca(false);
    let g = Arc::new(SoftwareGuard::default());
    let (me, my_key) = carol("docs-changed", &g);
    let (other, other_key, _) = person("docs-changed-other", "keys/bob_gost2015_256.p12");
    let l = library("docs-changed-lib");
    let cms = sign(&me, &nca, &my_key, "Akt.docx", b"pay 100 tenge".to_vec()).unwrap();
    let Kept::Added { id } = l.keep(me.clone(), cms.name.clone(), cms.bytes.clone()) else {
        panic!()
    };
    let both = sign(&other, &nca, &other_key, &cms.name, cms.bytes.clone()).unwrap();
    // the same signatures over another text: no signature in it checks
    let at = both.bytes.windows(3).position(|w| w == b"100").unwrap();
    let mut changed = both.bytes.clone();
    changed[at..at + 3].copy_from_slice(b"900");
    assert_eq!(
        l.keep(me.clone(), "Akt.docx.cms".into(), changed),
        Kept::NotMine
    );
    assert_eq!(
        l.file(id.clone()).unwrap(),
        cms.bytes,
        "the good copy stays"
    );
    assert_eq!(l.keep(me, both.name, both.bytes), Kept::Newer { id });
}

#[test]
fn in_person_rows_on_both_phones() {
    let nca = fake_nca(false);
    let (m, lv, _) = meeting_of("docs-meet-lawyer", &nca);
    let lawyer_lib = library("docs-meet-lawyer-lib");
    let first = m.signed();
    let Kept::Added { id } =
        lawyer_lib.keep_meeting(lv.clone(), m.id(), first.name.clone(), first.bytes, false)
    else {
        panic!()
    };
    assert_eq!(only(&lawyer_lib).status, DocStatus::InPerson);

    let (v, key, _) = person("docs-meet-signer", "keys/bob_gost2015_256.p12");
    let signer_lib = library("docs-meet-signer-lib");
    let (_, outcome, _) = come(&m, screen(true), &v, &key, &nca, true);
    let o = outcome.unwrap();
    assert!(o.accepted);
    let wid = signer_lib.wait_for(
        o.meeting.clone(),
        o.signature_id.clone(),
        first.name.clone(),
        "ALICE".into(),
    );
    assert_eq!(
        signer_lib.wait_for(
            o.meeting.clone(),
            o.signature_id.clone(),
            "x".into(),
            "y".into()
        ),
        wid,
        "one row per meeting"
    );
    let w = only(&signer_lib);
    assert_eq!(w.status, DocStatus::Waiting);
    assert!(!w.has_file);
    assert_eq!(w.lawyer.as_deref(), Some("ALICE"));
    assert_eq!(signer_lib.file(wid.clone()), None);

    // the lawyer's row follows each accepted signer
    let now = m.signed();
    assert_eq!(
        lawyer_lib.keep_meeting(
            lv.clone(),
            m.id(),
            now.name.clone(),
            now.bytes.clone(),
            false
        ),
        Kept::Newer { id: id.clone() }
    );
    assert_eq!(only(&lawyer_lib).signers.len(), 2);

    // finished: the archive timestamp adds no signature, and the row says everyone signed
    let done = m.finish().unwrap();
    assert_eq!(
        lawyer_lib.keep_meeting(
            lv.clone(),
            m.id(),
            done.name.clone(),
            done.bytes.clone(),
            true
        ),
        Kept::Newer { id: id.clone() }
    );
    assert_eq!(only(&lawyer_lib).status, DocStatus::Everyone);
    // a late copy from before the finish doesn't step it back; the same copy again changes nothing
    assert_eq!(
        lawyer_lib.keep_meeting(
            lv.clone(),
            m.id(),
            now.name.clone(),
            now.bytes.clone(),
            false
        ),
        Kept::AlreadyKept { id: id.clone() }
    );
    assert_eq!(
        lawyer_lib.keep_meeting(
            lv.clone(),
            m.id(),
            done.name.clone(),
            done.bytes.clone(),
            true
        ),
        Kept::AlreadyKept { id: id.clone() }
    );
    assert_eq!(only(&lawyer_lib).status, DocStatus::Everyone);
    assert_eq!(lawyer_lib.file(id.clone()).unwrap(), done.bytes);

    // the signer's final copy fills the waiting row
    assert_eq!(
        signer_lib.keep_meeting(
            v.clone(),
            o.meeting.clone(),
            done.name.clone(),
            done.bytes.clone(),
            true
        ),
        Kept::Newer { id: wid.clone() }
    );
    let d = only(&signer_lib);
    assert_eq!(
        (d.status, d.has_file, d.lawyer),
        (DocStatus::Everyone, true, None)
    );
    assert_eq!(d.signers.len(), 2);
    assert_eq!(signer_lib.file(wid).unwrap(), done.bytes);
}

#[test]
fn a_final_copy_from_a_chat_fills_the_waiting_row_too() {
    let nca = fake_nca(false);
    let (m, _) = meeting("docs-chat-lawyer", &nca);
    let (v, key, _) = person("docs-chat-signer", "keys/bob_gost2015_256.p12");
    let l = library("docs-chat-lib");
    let (_, outcome, _) = come(&m, screen(true), &v, &key, &nca, true);
    let o = outcome.unwrap();
    let wid = l.wait_for(
        o.meeting,
        o.signature_id,
        "Dogovor-signed.pdf".into(),
        "ALICE".into(),
    );
    let done = m.finish().unwrap();
    assert_eq!(
        l.keep(v, "from-telegram.pdf".into(), done.bytes),
        Kept::Newer { id: wid }
    );
    let d = only(&l);
    assert_eq!(d.name, "Dogovor-signed.pdf");
    assert_eq!(d.status, DocStatus::Signed);
    assert!(d.has_file);
}

#[test]
fn a_meeting_left_unfinished_becomes_a_signed_document() {
    let nca = fake_nca(false);
    let (m, lv, _) = meeting_of("docs-left", &nca);
    let l = library("docs-left-lib");
    let first = m.signed();
    l.keep_meeting(
        lv.clone(),
        m.id(),
        first.name.clone(),
        first.bytes.clone(),
        false,
    );
    l.meeting_closed(Some("another".into()));
    assert_eq!(only(&l).status, DocStatus::InPerson);
    l.meeting_closed(Some(m.id()));
    assert_eq!(only(&l).status, DocStatus::Signed);

    // at start-up, no meeting is open
    let l2 = library("docs-left-lib2");
    l2.keep_meeting(lv, m.id(), first.name, first.bytes, false);
    l2.meeting_closed(None);
    assert_eq!(only(&l2).status, DocStatus::Signed);
}

#[test]
fn what_a_cut_write_left_is_swept() {
    let l = library("docs-sweep");
    std::fs::create_dir_all(&l.dir).unwrap();
    let stray = l.dir.join(format!("{}.doc", "a".repeat(32)));
    let tmp = l.dir.join(format!("{}.tmp1234", "b".repeat(32)));
    std::fs::write(&stray, b"x").unwrap();
    std::fs::write(&tmp, b"x").unwrap();
    assert!(l.list().is_empty());
    assert!(!stray.exists() && !tmp.exists());
}
