//! The dial's outcomes as values: which of them spend the secret, and that
//! each has a message (`docs/spec/16-first-contact.md` FX-8(12)).
//!
//! The variants with a field are `#[non_exhaustive]`, so only code inside
//! the crate can build one: these checks live here for that reason.

use super::DialError;

// FX-8(12): the secret may be used again after "no answer" and "refused" and
// never after "no proof" or "unconfirmed", whatever `local` says. Broken: a
// table that marks "no answer" spent, or reads `local` as reusability.
#[test]
fn secret_spent_follows_the_outcome() {
    for local in [false, true] {
        assert!(
            !DialError::NoAnswer { local }.secret_spent(),
            "no answer, local {local}"
        );
        assert!(
            DialError::NoProof { local }.secret_spent(),
            "no proof, local {local}"
        );
        assert!(
            DialError::Unconfirmed { local }.secret_spent(),
            "unconfirmed, local {local}"
        );
    }
    assert!(!DialError::Refused.secret_spent(), "refused");
}

// FX-8(12): every outcome is an error with a message of its own. Broken: a
// missing Display or Error impl, or an empty message.
#[test]
fn every_dial_outcome_displays_and_is_an_error() {
    fn error<E: std::error::Error>(e: E) -> String {
        e.to_string()
    }
    for local in [false, true] {
        for text in [
            error(DialError::NoAnswer { local }),
            error(DialError::NoProof { local }),
            error(DialError::Unconfirmed { local }),
        ] {
            assert!(!text.is_empty());
        }
    }
    assert!(!error(DialError::Refused).is_empty());
}
