// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Files that end the program in their check, and the memory of it.

mod common;

use std::{cell::RefCell, panic::AssertUnwindSafe, rc::Rc};

use aspis_fonts::{
    Refused,
    loading::{Memory, Unused, WORDS, Words, check},
    service::Digest,
};
use common::{Made, Random};

/// A page that outlives a run.
#[derive(Clone, Debug)]
struct Page(Rc<RefCell<Vec<u64>>>);

impl Page {
    fn new() -> Self {
        Self(Rc::new(RefCell::new(vec![0; WORDS])))
    }
}

impl Words for Page {
    fn get(&self, at: usize) -> u64 {
        self.0.borrow()[at]
    }

    fn set(&mut self, at: usize, word: u64) {
        self.0.borrow_mut()[at] = word;
    }
}

fn digest(n: u8) -> Digest {
    [n; 64]
}

/// A run that ends in the check of this file. True if it was refused before.
fn ends_in(page: &Page, file: &[u8], digest: &Digest) -> bool {
    let mut memory = Memory::new(page.clone());
    let run = || check(file, digest, &mut memory, || panic!("it ends here"));
    match std::panic::catch_unwind(AssertUnwindSafe(run)) {
        Ok(done) => {
            assert_eq!(done.err(), Some(Unused::EndedTheRun));
            true
        }
        Err(_) => false,
    }
}

fn long() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../assets/fonts/NotoSansMono-Regular.ttf"
    );
    std::fs::read(path).unwrap()
}

#[test]
fn the_next_run_refuses_the_file_and_the_one_after_tries_once_more() {
    let page = Page::new();
    let file = long();
    let (bad, good) = (digest(1), digest(2));
    assert!(!ends_in(&page, &file, &bad));

    // It is refused now, and no other is.
    let mut memory = Memory::new(page.clone());
    assert!(memory.refuses(&bad));
    assert_eq!(
        check(&file, &bad, &mut memory, || ()).err(),
        Some(Unused::EndedTheRun)
    );
    let mut rests = 0;
    assert!(check(&file, &good, &mut memory, || rests += 1).is_ok());
    assert!(rests > 0, "a small file too");

    // It may have been somebody else's fault.
    let mut memory = Memory::new(page.clone());
    assert!(!memory.refuses(&bad));
    assert!(check(&file, &bad, &mut memory, || ()).is_ok());

    // The second time is the last.
    assert!(!ends_in(&page, &file, &bad));
    for _ in 0..5 {
        assert!(ends_in(&page, &file, &bad));
        let memory = Memory::new(page.clone());
        assert!(memory.refuses(&bad) && !memory.refuses(&good));
    }
}

#[test]
fn a_file_that_is_refused_ends_nothing() {
    let page = Page::new();
    let mut memory = Memory::new(page.clone());
    let no = check(b"no font", &digest(1), &mut memory, || ());
    assert_eq!(no.err(), Some(Unused::Refused(Refused::NotAFont)));
    let file = Made::plain("Plain").file();
    assert!(check(&file, &digest(2), &mut memory, || ()).is_ok());
    let memory = Memory::new(page);
    assert!(!memory.refuses(&digest(1)) && !memory.refuses(&digest(2)));
}

/// Whatever is in the page, and however many files end a run, nothing panics,
/// and the file that ended the last run is refused.
#[test]
fn the_page_holds_anything() {
    let mut random = Random(7);
    let file = long();
    for round in 0..50 {
        let page = Page::new();
        if round % 2 == 0 {
            let mut words = page.0.borrow_mut();
            words.iter_mut().for_each(|w| *w = random.next());
            if round % 4 == 0 {
                words[0] = u64::from_be_bytes(*b"fontmem1");
            }
        }
        for n in 0..100 {
            let digest = digest(n);
            if !ends_in(&page, &file, &digest) {
                assert!(Memory::new(page.clone()).refuses(&digest));
            }
        }
    }
}
