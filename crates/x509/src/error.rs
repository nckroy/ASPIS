// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The crate's errors. None carries data: an error says which rule the
//! input broke, and its test names that rule.

use core::fmt;

/// Defines a fieldless error enum, whose `Display` text is each variant's
/// literal.
macro_rules! errors {
    (
        $(#[$meta:meta])*
        $name:ident {
            $( $(#[$doc:meta])* $variant:ident => $text:literal, )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name {
            $( $(#[$doc])* $variant, )*
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $( Self::$variant => $text, )*
                })
            }
        }

        impl core::error::Error for $name {}
    };
}

errors! {
    /// Why octets aren't a structure this library reads (ADR 0083, rule 2).
    ///
    /// The first group comes from the scan, before anything is allocated.
    /// The second comes from decoding, and the third from ASPIS's own checks
    /// of what decoding lets through.
    DecodeError {
        /// More octets than the structure may have.
        TooLong => "too many octets",
        /// More elements than the structure may have.
        TooMany => "too many elements",
        /// Elements nested too deeply.
        TooDeep => "nested too deeply",
        /// The input ends inside an element, or an element runs past the one
        /// that holds it.
        Truncated => "an element is cut short",
        /// An indefinite length, or one not written in its shortest form.
        Length => "a length isn't in DER's form",
        /// A tag that no structure here uses, or that has the wrong form:
        /// tag 0, a number over 30, a string in parts, or a SEQUENCE or SET
        /// that isn't constructed.
        Tag => "a tag isn't in DER's form",
        /// Octets after the structure.
        Trailing => "octets after the structure",

        /// The elements aren't the structure's.
        Syntax => "not the expected structure",
        /// The structure's one DER encoding has other octets.
        NotCanonical => "not the DER encoding",

        /// The version isn't 3.
        Version => "not version 3",
        /// An issuer or subject unique ID.
        UniqueId => "a unique ID is present",
        /// A serial number that is zero, negative or over 20 octets.
        Serial => "serial number out of range",
        /// An algorithm other than ADR 0020's, or parameters on it.
        Algorithm => "not the realm's signature algorithm",
        /// A public key that isn't 2,350 whole octets.
        Key => "public key of the wrong length",
        /// A signature that isn't 3,693 whole octets.
        Signature => "signature of the wrong length",
        /// A distinguished name with more than 16 parts, a part that doesn't
        /// hold exactly one attribute, or a value that isn't 1 to 64 octets
        /// of a string type, with no control character.
        Name => "a name isn't in the accepted form",
        /// Dates in the wrong order.
        Validity => "the dates are out of order",
        /// No extensions, or more than 16.
        Extensions => "no extensions, or too many",
        /// Two extensions with the same OID.
        DuplicateExtension => "an extension appears twice",
        /// A list that must hold something is empty, or a key usage names no
        /// usage.
        Empty => "a list is empty",
        /// A name constraint with a minimum or a maximum.
        Subtree => "a name constraint has a minimum or maximum",
        /// A date before 1970 or after 9999, or a date before 2050 written
        /// as GeneralizedTime.
        Time => "a date isn't in the accepted form",
    }
}

errors! {
    /// Why a certificate that decodes isn't one this library vouches for.
    ProfileError {
        /// The public key's octets aren't a key.
        Key => "the public key is malformed",
        /// The signature doesn't verify under the issuer's key.
        Signature => "the signature doesn't verify",
    }
}

errors! {
    /// Why a text or a distinguished name isn't one of ASPIS's names (ADR
    /// 0083, rule 3).
    NameError {
        /// A domain longer than 249 octets.
        TooLong => "domain too long",
        /// Fewer than 2 labels, or more than 8.
        LabelCount => "not 2 to 8 labels",
        /// A label that is empty, longer than 63 octets, or starts or ends
        /// with a hyphen, or a last label that doesn't start with a letter.
        Label => "malformed label",
        /// A character other than a lowercase letter, a digit or a hyphen.
        Character => "character not allowed in a domain",
        /// `none.invalid`, which the name constraints use for "no host".
        Reserved => "reserved domain",
        /// An identity that doesn't start with `spiffe://`.
        Scheme => "not a spiffe:// identity",
        /// An identity whose path isn't one object ID in its text form.
        ObjectId => "the path isn't an object ID",
        /// A distinguished name that isn't a CA's or the tree's.
        CaName => "not a CA's name",
        /// Generation 0.
        Generation => "generation 0",
    }
}

errors! {
    /// Why a number or an OID isn't usable in a certificate (ADR 0083, rules
    /// 4 and 9).
    NumberError {
        /// Randomness that is all zeros, as from an unchecked entropy read.
        Randomness => "the randomness is all zeros",
        /// Enterprise number 0, which IANA reserves.
        Reserved => "reserved enterprise number",
        /// 32473, the enterprise number for documentation, or an OID under
        /// it.
        Example => "the enterprise number for documentation",
        /// An ID whose class isn't `realm`.
        NotRealm => "not a realm's ID",
        /// An OID that can't be a realm's policy arc: too short, too long,
        /// or `anyPolicy`.
        PolicyArc => "not usable as a policy arc",
        /// A time before 1970 or after 9999.
        Time => "time out of range",
    }
}
