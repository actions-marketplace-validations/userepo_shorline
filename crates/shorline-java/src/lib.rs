//! The Java analyzer for Shorline.
//!
//! The API is not stable: any 0.x release can change it, so pin an exact
//! version.
//!
//! An [`Analyzer`] parses a Java source file and reports each call or
//! constructor that selects a cryptographic algorithm as a
//! `shorline_core::Finding`. It also reports, at low confidence, each
//! string constant that names an algorithm no matched call reads, and, as
//! key material, each key built from bytes with `new SecretKeySpec`.
//!
//! What it recognizes is data, not code: a table of rules, each naming a
//! static method or a constructor and which of its arguments holds the
//! algorithm name or the curve; a table of the names and curves Java code
//! writes; and a table of the modules whose import brings in a class some
//! rule names. All three ship inside the crate.
//!
//! The rules cover the factory methods of the Java Cryptography
//! Architecture: `Cipher`, `Signature`, `KeyPairGenerator`, `KeyAgreement`,
//! `KeyFactory`, `SecretKeyFactory`, `MessageDigest`, `Mac`, `KeyGenerator`,
//! `KEM`, `KDF`, `AlgorithmParameters` and `AlgorithmParameterGenerator`, and
//! the `ECGenParameterSpec` and `NamedParameterSpec` constructors. They also
//! cover BouncyCastle's own API: its engines, key wraps, integrated
//! encryption, modes, paddings, signers, agreements, key encapsulation, key
//! pair generators, key derivation, MACs, digests and curve lookups, built
//! with `new` or with a static `newInstance()`, the static methods of its
//! password hashes and of `DigestFactory`, and the `JcaContentSignerBuilder`
//! of its PKIX library.
//!
//! An argument is read when it is a string literal, or a constant, local,
//! parameter or field the file declares, with the values it can hold
//! where it is read. It can also hold several names: a local set in
//! several branches, the two sides of a `?:`, or a call to a method of the
//! file that returns one of several. Each name it can hold is a finding
//! of its own.
//!
//! It can also be a constant that another file declares: a `static final
//! String` whose value is a literal or another such constant, named with
//! its class, through a static import, or inherited. One file's scan does
//! not see it. Each [`Scan`] returns the [`Declarations`] of its file and
//! what it [`Sought`] elsewhere; a [`DeclarationIndex`] made of all the
//! declarations tells which files to pass to [`Analyzer::rescan`], which
//! reads those constants.
//!
//! A parameter holds what the calls in the same file pass to its method or
//! constructor; the constants of an enum are calls of its constructor. That
//! is all it can hold when the method or constructor is `private`, or an
//! enum's constructor, and every use of it in the file is read.
//!
//! A name can also come through an enum of the file: `x.field`, a call of a
//! method that the enum declares with no parameters, or `x.name()`, where
//! `x` is a constant written out or a name declared with the enum's type.
//! Each constant that `x` can hold gives what the constructors it runs
//! leave in the field. `x` can hold any constant when a method, or code
//! that the file does not show, can give it one, and otherwise those that
//! the file gives it. Where the code fixes the constant in a way that is
//! not followed, as `valueOf("NEW")` and an array or a list written out do,
//! the argument is not read. Neither is a field or a method of an enum with
//! a constant that has a body of its own.
//!
//! A name can come from a table that the file writes out too: an array, or
//! what `List.of`, `Set.of`, `Arrays.asList`, `Map.of` and `Map.ofEntries`
//! make. A loop over it gives each element, and so does a lookup whose index
//! or key can differ from run to run. One whose index or key the code fixes,
//! as in `NAMES[0]`, is not read. The names are defaults where code that is
//! not read can put others in the table.
//!
//! Where an argument can also hold a value the code does not show, such as
//! what another file passes to a method or a setter, or what another
//! file's method returns, each name the code does show is a default: a
//! finding of confidence [`Confidence::Default`]. A parameter or a local
//! given a fallback, `if (name == null) name = "AES";`, gives its fallback
//! that way, and so does one that keeps its own value otherwise, `name =
//! given != null ? given : name`: a name read inside its own assignment
//! holds what it held before. A field gives what it is declared with and every value the
//! file assigns it, wherever that is; when code in another file can assign
//! it, those are defaults too.
//!
//! A generator held in a local given one value takes the key size or curve
//! its `initialize` or `init` call sets. A curve is read as a name is, when
//! it has one value that is not a default. A size is read from a number, or
//! from a name of the file that can hold only that number.
//!
//! [`Confidence::Default`]: shorline_core::Confidence::Default
//!
//! A key built with `new SecretKeySpec(bytes, "AES")` is a finding of the
//! kind `KeyMaterial`, named by its last argument, which is read as any
//! name is; of a transformation given there, such as `AES/GCM/NoPadding`,
//! the first part names the key. It is inventory: the call that uses the
//! key is the use of the algorithm, so a constant that only a key reads
//! is still reported on its own. The finding has a size in bits where the
//! file shows how many bytes the key takes: the length the constructor is
//! passed, or else the length of the array, made in place as `new
//! byte[16]` or with its elements written out, or held in a name of the
//! file that can hold only that array. An `IvParameterSpec` names no
//! algorithm and is not reported.
//!
//! The source text of a finding leaves out the parts of the code that can
//! hold a secret, since reports are passed on to others. A string or
//! character literal stays only where the matched call takes it itself, as
//! in `Cipher.getInstance("AES", "BC")`, also through parentheses, a cast,
//! `?:`, `+`, an assignment and the results of a `switch`. One inside
//! another call becomes `…`, as in `Hex.decode(…)`, and so do the elements
//! of an array written out, the bytes of a key unless they are a plain
//! name, and code that does not parse. Comments are left out. A secret
//! given straight to a matched call, or written as a number, still shows.
//!
//! `SSLContext.getInstance("TLSv1.2")` is a finding of the kind
//! `Protocol`, whose name is read as any name is. It names no algorithm:
//! those are agreed when a connection opens. The name `Default` is read as
//! TLS, which is what the JDK's own context runs.
//!
//! BouncyCastle code builds one object from others: an engine inside a
//! mode, a digest inside a signer. What is built inline as such an
//! argument folds into one finding: `new GCMBlockCipher(new AESEngine())`
//! is AES in GCM.
//!
//! # Limits
//!
//! - An argument with no name the code shows gives a finding with no
//!   algorithm: a constant of the JDK or of a library, a parameter with no
//!   fallback that no call read here gives a name, a concatenation, or what
//!   a method returns, unless the method is of this file, cannot be
//!   overridden, and returns names itself. A method is not read when
//!   another of its name takes the same number of parameters or a variable
//!   number, or when it has no body. In a class that extends another, a
//!   call with arguments is not followed: the class may inherit a method
//!   that fits them better. One inherited from an interface is not looked
//!   for, so such a call is read from the class's own method.
//! - What a call passes to a parameter is read when the call is sure to run
//!   the method or constructor. It is written with the method's name alone
//!   or on `this` in the method's own class, on that class's name, or as
//!   `new Type(…)`, `this(…)` or `super(…)`. The file has no other of that
//!   name with as many parameters or a variable number. For a method, no
//!   supertype in the index has one that could take the call, and in a class
//!   that extends another, the parameter is a `String`.
//! - A use that may run a `private` method or constructor in another way
//!   makes its names defaults: a call on another object, `outer.new
//!   Type(…)`, a method reference, or a call by the method's name alone in a
//!   nested class. So does code that does not parse.
//! - The names that calls pass to a method of an anonymous class or of a
//!   compact source file, or to the compact constructor of a record, are
//!   not read.
//! - A local's or a parameter's values are those given before the read
//!   that no later assignment replaces: one in the same block as the
//!   value, or in a `case` group it falls into, or one earlier in the
//!   block that holds the read. One given in another branch of the `if`
//!   or `switch` that holds the read, or after it, leaves the argument
//!   unknown. One given where it cannot reach the read in some other way,
//!   such as before a `return`, is still counted.
//! - A field's values are not ordered: one assigned just before the read
//!   does not replace the others, since another method may run between.
//!   What it is declared with is left out when setting up always replaces
//!   it with a value that does not read it: for a field of each object,
//!   an initializer block after it or every constructor; for a `static`
//!   field, a `static` block after it. Code that sets up the object or
//!   class still sees it until such an assignment runs; a method that
//!   code calls first could still see it too, and that is not looked for.
//!   A lambda in that code is taken to run once setting up is done; one
//!   run at once, as by `forEach`, still sees the declared value.
//!   A field written `this.name` is looked up in the class around it, and
//!   `Type.NAME` is the `static` field of that type. One assigned through
//!   another object, `other.name = …`, makes every field of that name able
//!   to hold a value not shown.
//! - A `private` or `final` field is taken to hold only what the file
//!   gives it, though reflection, as a JSON mapper uses, can set it too.
//!   In the same way, a `private` method or constructor that the file calls
//!   is taken to get only what those calls pass, though reflection or a
//!   builder that Lombok writes can call it too.
//! - The names a `switch` compares a parameter with are not read: in
//!   `switch (name) { case "EC": break; default: name = "RSA"; }`, RSA is
//!   a default and EC is not reported.
//! - A generator whose name can be one of several, or is a default, takes
//!   no key size.
//! - A call to a method of this file by its name alone, inside a class
//!   nested in the method's class, is not followed: the nested class may
//!   inherit a method of that name.
//! - More than 8 names, a local set in more than 32 places, a chain of
//!   more than 8 names that each hold the next, or a value that takes
//!   more than 64 branches, returns, names and calls to read leaves the
//!   argument unknown. Where that comes from what calls pass, or from
//!   constants of other files, the argument is read without either.
//! - A key size or curve is read only from a generator held in a local
//!   variable and set in the same method. Every initializer call on it
//!   counts, wherever it runs: one inside an `if`, or one after the keys
//!   are made, still sets the size.
//! - A key has no size when its bytes come from elsewhere: a parameter,
//!   what a method returns, or a name that can hold more than one array.
//!   The same goes for an array whose length is written other than as a
//!   decimal number or a name of one, such as `new byte[128 / 8]` or `new
//!   byte[0x10]`, and for a key of more than 1,024 bytes: an array that
//!   long is a buffer or other data. Of the classes that build a key,
//!   only `SecretKeySpec` is reported.
//! - A BouncyCastle class that takes its algorithm from the engine or
//!   signer it is given, such as a mode, a padding, `CMac`, `GMac` or
//!   `DSADigestSigner`, is not reported when that engine is built
//!   elsewhere, such as in a local or in either branch of a `?:`. The
//!   engine is, where it is built.
//! - An engine no rule names is not reported on its own. A class that
//!   takes its algorithm from such an engine, built inline, is a finding
//!   with no algorithm, and a digest passed beside the engine is reported
//!   on its own.
//! - A class whose algorithm has no family, such as `RIPEMD160Digest`, is
//!   a finding with no verdict. Built inline as the digest another class
//!   hashes with, it does not fold in: that class is reported with no
//!   digest, and the digest beside it. Built inline as a part, such as
//!   OAEP's hash or a mask hash, it folds in and is not reported.
//! - A curve looked up by name reaches a BouncyCastle key pair generator
//!   through other objects, so it is reported on its own, and the
//!   generator as EC with no curve.
//! - Which of two declarations a name means is not decided. Every one it
//!   could mean is looked for: the nearest in the file, those that a class
//!   on the way to it inherits, and, when the file has none, those that
//!   its imports and its package bring in. Where their values differ, or
//!   one is not a text constant, the name is not read. A search past a
//!   limit, such as 64 steps up from a type to its supertypes, counts for
//!   nothing: the name is read as its own file alone shows it.
//! - An inherited field that is not `final` is not read, since an
//!   assignment to it in the class that inherits it is not told apart.
//! - A type that no file of the index declares is passed over. When a class
//!   inherits a constant or a member type from such a type, or the file's
//!   package has such a class, another of the same name may be read in its
//!   place, and may name the wrong algorithm. When a class inherits a method
//!   from such a type, a call that runs it may be read as one of the class's
//!   own method of that name.
//! - Inside a class nested in another, an assignment to an inherited field
//!   by its name alone counts for the field of that name that the outer
//!   class declares.
//! - A constant whose name also means a key type or a family, such as
//!   `EC`, `RSA`, `DH` or `SHA`, is not reported on its own.
//! - A class is recognized by its imports within one file. A class in the
//!   same package as the file, used without an import, is not.
//! - A module import brings in classes only for `java.base` and `java.se`.
//! - A type declared in another file can hide an imported class of the
//!   same name. One is seen: a class in the file's own package, which
//!   hides an on-demand or a module import, when it is in a file of its
//!   own name in the same directory, as a [`ClassFile`] says. These are
//!   not seen:
//!   - one of that package in a file of another name or in another
//!     directory, as where tests sit apart from the code they test;
//!   - one that an on-demand import of another package brings in, which
//!     hides a module import;
//!   - a member type that a class inherits.
//! - The fields of a compact source file, whose methods sit in no class,
//!   are read as locals are: one declared after the method that reads it,
//!   or read as `this.name`, leaves the argument unknown.
//!
//! # Maven build files
//!
//! A [`MavenAnalyzer`] reports, at low confidence, each dependency a
//! `pom.xml` declares on a library that implements cryptography, from a
//! table of about twenty that ships inside the crate. Each [`Pom`] is read
//! on its own, then the analyzer works out versions across all of them;
//! [`MavenAnalyzer::findings`] says how, and what it leaves unknown.
//!
//! # Gradle build files
//!
//! A [`GradleAnalyzer`] does the same for Gradle builds: the dependencies
//! that build scripts in either DSL declare, the libraries of version
//! catalogs, and what each `gradle.lockfile` says Gradle resolved, which
//! includes libraries other libraries bring in.
//! [`GradleAnalyzer::findings`] says how versions are found.

mod analyzer;
mod declarations;
mod gradle;
mod libraries;
mod lines;
mod maven;
mod modules;
mod names;
mod rules;
mod scope;
mod search;

#[doc(inline)]
pub use analyzer::{Analyzer, ClassFile, ClassFiles, Scan, ScanError};
#[doc(inline)]
pub use declarations::{DeclarationIndex, Declarations, Sought};
#[doc(inline)]
pub use gradle::{GradleAnalyzer, GradleError, GradleFile, is_gradle_file};
#[doc(inline)]
pub use maven::{MavenAnalyzer, Pom, PomError, is_pom};
#[doc(inline)]
pub use rules::RuleError;

/// The largest build file Shorline reads, in bytes. A larger file is
/// skipped: real build files are well under 1 MB.
pub const MAX_BUILD_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The rules that ship with Shorline: the JCA's, then BouncyCastle's.
const RULES: &str = concat!(
    include_str!("../rules/jca.toml"),
    "\n",
    include_str!("../rules/bouncycastle.toml"),
);

/// The algorithm names that ship with Shorline.
const NAMES: &str = include_str!("../rules/names.toml");

/// The modules whose import brings in classes the rules match.
const MODULES: &str = include_str!("../rules/modules.toml");

/// The crypto libraries that ship with Shorline, by Maven coordinates.
const LIBRARIES: &str = include_str!("../rules/libraries.toml");
