//! The committed content-addressed objects: their list and the store that
//! serves them by hash. The client's tests read the list from this source file.

use super::*;
use crate::cid::{Cid, CidParseError};
use crate::identifier::Sha256Hash;
use crate::limits::MAX_ANNOUNCEMENT_BYTES;
use sha2::{Digest as _, Sha256};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::str::FromStr;

/// Every content-addressed object committed to this repository, as
/// `{network}/{cid}`, sorted.
///
/// Written down for the same reason as [`ALL_CHAIN_FIXTURES`]: the store is
/// read by listing a directory, so an object that vanished from disk would
/// simply stop being served, and its rows would fail as content not found
/// rather than as a lost fixture. Listing them makes a deletion, or an object
/// nobody listed, fail by name ([`cas_fixture_tree_matches_the_list`]). This
/// is the one hand-written list of these CIDs; the capture tool derives the
/// set it writes from the vector files.
pub(crate) const ALL_CAS_OBJECTS: &[&str] = &[
    "mutinynet/bafkreiah7b22bm32shbwcdv4jjyyc4v54i3fflbzfeoqvkolx42ddh4i7a",
    "mutinynet/bafkreibnbaapzc65jtz36klbbulrng26iubta3sixp7iwr3rmqip5hz6ea",
    "mutinynet/bafkreibning6ewsubcy5ibb5rfleykrig355khei5ooljjy75lsd3t32w4",
    "mutinynet/bafkreibwdvqmbl2yxvx2dhywmjt6tyyiquqmxlvomdmsavdvmnbmclbb5q",
    "mutinynet/bafkreicvlw2tf4kdppdky2472jfkqxwokykals2rdufjkhmisdu42i4ije",
    "mutinynet/bafkreid3alz67xpkduhkkrmp6roi5kmdkeqxq7d2d4k3jqdybnvxc2ainu",
    "mutinynet/bafkreidechutq3wqmpjtoqzism6hbnio52hmibga6zfdpol6hs6i7i7o2q",
    "mutinynet/bafkreidfcqye6xmy6osbprw3xn7iaftc6ymdlncnpqdd4fzuk522jf52c4",
    "mutinynet/bafkreidgwnnbp5eqhsx4zr2v7nvnr56fsrk47qgt547spddndkos3trfuu",
    "mutinynet/bafkreidzju6chtog7k2decyihhggbnpoyxpy6ybptntdqvjn6symjhhxym",
    "mutinynet/bafkreie6qse7mpydwzxuerllq5pghhcuzzji7tzbsoopeiosy6vthsi4qm",
    "mutinynet/bafkreiekhsvraugvidhkc2io2wk4qlgwdqqo3wu5utvtgx3bkdcncxdnx4",
    "mutinynet/bafkreif6gnorknrmqxjbecn6gfeikifduqgl23hdy66q7k4bqjd3r5la4y",
    "mutinynet/bafkreifmecrs7wq422g5kdcvhvh57hhuphbhydumhrawrm2ljozuvb7zd4",
    "mutinynet/bafkreify5apy4t246uee6xsyajc6ogval4nnxsuyiuiot6tp762o2y33de",
    "mutinynet/bafkreigdb26bhsvvstnxrp3ya27h6cpqpjdtj62pjw6hdgde2pvejvr4ca",
    "mutinynet/bafkreiguzdrscnotmog3xujskoe7tfnn6q7ttrlpg3wvdwedletkpipfca",
    "mutinynet/bafkreih6a4iemse3nvixnb6kur4ynzqrt7j7zwu4z3kaednq4gockrrg34",
    "regtest/bafkreiazeiihzksiesslhj5pxsecjf6rldryfu73gc4jkidyuw6twr52xq",
    "regtest/bafkreib5h6hnqv3i652akuijilrtiho7sbiib4c7mxbula7h7md7emspsu",
    "regtest/bafkreibef4o76p54mzqr5aeqsjnls5ft6bfbyzx57sybi4drintnlikuoq",
    "regtest/bafkreibjmrfw7xavspyalkl6ixxeqdt5757tybxebvaeaklmr7ijfi56mm",
    "regtest/bafkreiboc64uu4sitnztmb5i23piigrzktwu6nrk7gck3eecwd2tbnn6cq",
    "regtest/bafkreiceccenicbdpau3ixkxsmjcdl5mqypx7qz22yn57bpzdyrl5pktry",
    "regtest/bafkreicgzg33mzkrwwlbrbywvccfyqlsbkz6qhstfla5gktizjhvjlqg64",
    "regtest/bafkreicrcgkvnzdbd73yhejqsaikhf4chxhefh7r3svxibcbukzq7hil5m",
    "regtest/bafkreicrsswftejwpyk4idsl47btgdl6ouxmx2qur37i3cypmydgsvm6pe",
    "regtest/bafkreicrwva4hant374hfaoxxk2rab2wbiaxlvrjqi3upq6sruljguezdm",
    "regtest/bafkreidtsnegyrhs25mr63f36qkxx545hs7og3h33c5yzgt27cxpwryqdq",
    "regtest/bafkreidx6snyxmvziad2or7invcguesp3krpk4jszzkryhrnarnarrskti",
    "regtest/bafkreie2by5nwtpegnxjdjcik22ecvora6r6m4yewvsxcipm3qbrbze4ey",
    "regtest/bafkreiegatpm6psk2aixzenevd7jytby7tslqildxjhbgm53dtiot5y7ku",
    "regtest/bafkreieicuw3w6nybx5pfh4saylonvmsztblz2s7ox56pxzau4hxldmg64",
    "regtest/bafkreig2x7dosk7xzfmowb2pc5cmutbk3y5qybka6i5poc7xg2g4apoj3m",
    "regtest/bafkreigmx5cobn5bm2cbqgmrq5kucqu77ula6rrnayv74br4yshxznvux4",
    "regtest/bafkreigrizq5mnpzb7vijovpi57bv5brbj5qeggyk2eqdyufo7ivid6jpe",
    "signet/bafkreiaezskwerpuu3pue46sbhx5nfsyf77mk2fjfi32xtoabuuz5q3wf4",
    "signet/bafkreibcbzj4d446vpts7xbs7hiydyszvh2ogq2inygfmw3j32boxlkjmm",
    "signet/bafkreibcv7evvltdod3lfemtd3dj5tzdcbbdqumaiyfzoqa2nvrrnjvycu",
    "signet/bafkreic5mmfsof2j6taeo7vywsiptjkrziko2lzjxzcwy43h3x4ylmscoq",
    "signet/bafkreicl3bza4yerqawxhnzqm3kre6efky6eqe5ui44cx5bf672gvzbfym",
    "signet/bafkreidgcgxqzzlguls6mahucl3lsgqbbv6dbiio7napqfsncl7kqdoofu",
    "signet/bafkreidl6gyt6ca3hi2yh5jskj745ulwviwvv7vgvz3sltbuzpgnbcgj5y",
    "signet/bafkreieajstodlkuqenwhsnot3rulkj5ez7ulr2rq5afqikqkdlpkm4a4u",
    "signet/bafkreieuxy5b3l6mtuyktrqqdy2zbog473wyn225lhmv6vbrh5b3y2ygk4",
    "signet/bafkreiewcbtbqxinpup3i33dtgsljuowxvjfz5mg6yu57ipyd6gd7dz7r4",
    "signet/bafkreif6irytitkxbjzxqp4bbixkpk42lb6hvwmu2a5dmprovlou7i5m3y",
    "signet/bafkreifas2qqlfigoypjabtknpexneeze2refqyzelugqbq5ylpa2ys2xa",
    "signet/bafkreifbcfzlxxexeqxewgnd26ptktrfdx4j7s4j4iz4nu77zh6wxi6ywq",
    "signet/bafkreifkfglpgri2roza5jwndoszxhm337wci35exiyqkgslco6fgyyrxq",
    "signet/bafkreifzgj6ovd4zbpylwe6z3nbavgzbm2mzoixngfzv5joalbuhfuhz7e",
    "signet/bafkreigobfl7fmdcyjpq2azm3ya6qiyzph5g7ozgn4zlf3y73kqzlpqluq",
    "signet/bafkreigvywiczusyc6tdwkk235nlqyxujfk6iuntlpjektp6kgctwnu2se",
    "signet/bafkreihc35qhp3vkka5h74udqjigaseuwcjzvxsn6hnw7kohkonjstdjd4",
    "testnet4/bafkreia2jsvfmycu2mpd3udfaxvk75wrvxt65g33c4k27st42qqfkeo5aa",
    "testnet4/bafkreiazpwcedhvbevdtcv57n6hrjezm5r5i244xtu6l5lokpshv4rskwm",
    "testnet4/bafkreibmcptklaybodrhkjiws22prl6nxf77vay5budv7lonbjct2h6iku",
    "testnet4/bafkreibnv7jk75nwe2nyilrz5paibfbx77yatqylkb32fq76oz4ayu3i6u",
    "testnet4/bafkreibu7p74sipspetzynou3rfg7vawazp74outmrbndnv256xqnwmyqe",
    "testnet4/bafkreicoi5i6trwfb4tuzk45zarkvvbotoaom5jqkhe5po2zq5u52idd3y",
    "testnet4/bafkreicw54n55v5zthhc2kjkftz7mcqd6btgugcoywa7sifeea2vncckte",
    "testnet4/bafkreid45auvxlq7kgftc2kzhkhmwuwe3vpjmkf5l2uukre3lwckfuqawu",
    "testnet4/bafkreidnpsq3hbjjlkxdfmfydho6v3mk7v2ntibbobuzx3gjlfvn5rzebq",
    "testnet4/bafkreie3yd3eiwelragwfcxfh2b67uwr5eao6izlizfdvnf46dwt4jqe6e",
    "testnet4/bafkreiercgyr7s3ehyqyy7bhn4mqo7roii4scitbav4c4klpjnyq7dzlua",
    "testnet4/bafkreieri6qtghryoo47oybguw67xptk2qgzkwn4qnj7damrb7sr2iqbte",
    "testnet4/bafkreifdlr5sim6wladoiiepbvrpqhbgoexv4hmm2qpmtbdqxrbxccwdjy",
    "testnet4/bafkreig6q3r7rxq4bymg6dtsalru5jhabjmwkgk5rx3dmioqg3kz6c2wk4",
    "testnet4/bafkreigjineszjr7kztt7mcyg2yubeg4npvwe2a24z3mk722jwfp4kdw3a",
    "testnet4/bafkreigopzqwpcd7olw2dnr25mqj2nivyb7njkpw2w64p4aoab2yy6bzue",
    "testnet4/bafkreihpdfcn3j4rgtv7nboyewdkxgrsbpajdh4botqlgkli44kkbvhsua",
    "testnet4/bafkreihpesobtv3eedncrgcxqhtavh5zf4z2gqb7mypcq32fnu7tqnoqfu",
];

/// The content-addressed objects of one network, read from a directory of
/// files named by CID ([`read_cas_store_in`]), answering a resolver's content
/// rounds the way a content source does: the bytes of each requested hash it
/// holds, nothing for one it lacks, so the resolver judges that content not
/// available.
///
/// It records every hash a round requested and every one it could not
/// answer, so a test can say exactly which content a resolve read.
#[derive(Debug, Default)]
pub(crate) struct CasStore {
    pub(super) objects: HashMap<Sha256Hash, Vec<u8>>,
    requested: RefCell<HashSet<Sha256Hash>>,
    missing: RefCell<HashSet<Sha256Hash>>,
}

impl CasStore {
    /// A store that holds nothing: every content round is answered not
    /// available. The unit-test drivers, which replay no vector, use it.
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// How many objects the store holds.
    pub(crate) fn len(&self) -> usize {
        self.objects.len()
    }

    /// The SHA-256 of every object held.
    pub(crate) fn hashes(&self) -> HashSet<Sha256Hash> {
        self.objects.keys().copied().collect()
    }

    /// The answer to one content round: the bytes of each hash in `hashes`
    /// the store holds, and nothing else. A hash the round did not request is
    /// never answered, since the resolver refuses an answer it did not ask
    /// for. Every requested hash is recorded, and so is every one the store
    /// lacks.
    pub(crate) fn answer(&self, hashes: &[Sha256Hash]) -> HashMap<Sha256Hash, Vec<u8>> {
        let mut answered = HashMap::new();
        for hash in hashes {
            self.requested.borrow_mut().insert(*hash);
            match self.objects.get(hash) {
                Some(bytes) => {
                    answered.insert(*hash, bytes.clone());
                }
                None => {
                    self.missing.borrow_mut().insert(*hash);
                }
            }
        }
        answered
    }

    /// Every hash a content round has requested of this store.
    pub(crate) fn requested(&self) -> HashSet<Sha256Hash> {
        self.requested.borrow().clone()
    }

    /// Every requested hash this store did not hold.
    pub(crate) fn missing(&self) -> HashSet<Sha256Hash> {
        self.missing.borrow().clone()
    }
}

/// Why a directory of content-addressed objects does not load, naming the
/// path at fault.
#[derive(Debug, onlyerror::Error)]
pub(crate) enum CasStoreError {
    /// A file name that is not a CID in its canonical text, `b` and lowercase
    /// base32 without padding.
    #[error("{path}: the file name is not a CID in its base32 text")]
    FileName {
        /// The file.
        path: String,
        /// Why the name is not a CID.
        #[source]
        source: CidParseError,
    },

    /// A file whose bytes do not hash to the SHA-256 its CID name carries.
    #[error("{path}: the file's SHA-256 is not the digest its name carries")]
    HashMismatch {
        /// The file.
        path: String,
    },

    /// An entry that is not a regular file, such as a subdirectory or a
    /// symbolic link.
    #[error("{path}: a content store holds only files named by CID")]
    NotAFile {
        /// The entry.
        path: String,
    },

    /// A file larger than any content the resolver reads, refused unread.
    #[error("{path}: the file is {size} bytes, over the {limit}-byte bound on stored content")]
    TooLarge {
        /// The file.
        path: String,
        /// Its size in bytes.
        size: u64,
        /// The bound, [`MAX_ANNOUNCEMENT_BYTES`].
        limit: usize,
    },

    /// The directory, one of its entries, or a file in it could not be read.
    #[error("cannot read the content store at {path}")]
    Unreadable {
        /// The path that could not be read.
        path: String,
        /// The I/O error reading it.
        #[source]
        source: std::io::Error,
    },
}

/// Read every object in `dir` and check it against its name.
///
/// Each file's name is parsed as a CID and the SHA-256 of its bytes, read
/// exactly and never as text, must be the digest that CID carries. Entries are
/// read in file-name order, so the first refusal is reproducible; a dot entry
/// is skipped. Symbolic links are not followed: a link, like a subdirectory, is
/// not a file. A file over [`MAX_ANNOUNCEMENT_BYTES`], the largest content the
/// resolver reads, is refused before it is read. A `dir` that does not exist
/// is an empty store: a synthetic corpus fetches nothing and ships no `cas/`
/// directory.
///
/// A twin of the client's `DirectoryContentSource::open`
/// (`crates/did-btcr2-client/src/content.rs`), which chain-capture reads the
/// same tree with; the core cannot depend on the client. The two share these
/// rules and their refusal messages ([`CasStoreError`] mirrors the client's
/// `DirectoryStoreError`), except a missing directory, which the client
/// refuses: its caller decides whether to open one at all. A rule changed in
/// one belongs in the other. Two tests keep the readers in step: both run the
/// shared table of good and bad stores in `src/cas_store_cases.rs` and must
/// load or refuse each alike (the same objects by CID with the same bytes, or
/// the same refusal kind and message; the missing directory is the one row
/// whose outcome differs), and a client test checks that the client loads,
/// for each network, exactly the objects [`ALL_CAS_OBJECTS`] lists.
pub(crate) fn read_cas_store_in(dir: &Path) -> Result<CasStore, CasStoreError> {
    let unreadable = |path: &Path| {
        let path = path.display().to_string();
        move |source| CasStoreError::Unreadable { path, source }
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(CasStore::empty()),
        Err(e) => return Err(unreadable(dir)(e)),
    };
    let mut entries = entries
        .collect::<Result<Vec<_>, _>>()
        .map_err(unreadable(dir))?;
    entries.sort_by_key(std::fs::DirEntry::file_name);

    let mut objects = HashMap::with_capacity(entries.len());
    for entry in entries {
        // A name that is not UTF-8 is read lossily: the replacement character
        // is not base32, so the parse refuses it.
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_dot_entry(&name) {
            continue;
        }
        let path = entry.path();
        let named = || path.display().to_string();
        let metadata = std::fs::symlink_metadata(&path).map_err(unreadable(&path))?;
        if !metadata.is_file() {
            return Err(CasStoreError::NotAFile { path: named() });
        }
        if metadata.len() > MAX_ANNOUNCEMENT_BYTES as u64 {
            return Err(CasStoreError::TooLarge {
                path: named(),
                size: metadata.len(),
                limit: MAX_ANNOUNCEMENT_BYTES,
            });
        }
        let cid = Cid::from_str(&name).map_err(|source| CasStoreError::FileName {
            path: named(),
            source,
        })?;
        let bytes = std::fs::read(&path).map_err(unreadable(&path))?;
        if Sha256::digest(&bytes).as_slice() != cid.sha256().as_bytes() {
            return Err(CasStoreError::HashMismatch { path: named() });
        }
        objects.insert(cid.sha256(), bytes);
    }
    Ok(CasStore {
        objects,
        ..CasStore::default()
    })
}

/// The command that re-creates the content-addressed objects of
/// `network_dir`, for the panic messages: regtest's come out of the Polar
/// export, the other networks' from a gateway.
fn cas_capture_command(network_dir: &str) -> String {
    if network_dir == "regtest" {
        "cargo run -p chain-capture -- cas-import --network regtest --blocks <dir>".to_string()
    } else {
        format!("cargo run -p chain-capture -- cas-fetch --network {network_dir} --gateway <url>")
    }
}

/// The content-addressed objects of `network_dir` in `corpus`, checked on
/// read ([`read_cas_store_in`]).
///
/// **Panics** naming the path, the cause and the command that re-creates the
/// store. These fixtures live in this repository, not a submodule, so a store
/// that does not load is a bug, never a row to skip.
pub(crate) fn read_cas_store(corpus: &Corpus, network_dir: &str) -> CasStore {
    let dir = corpus.cas.join(network_dir);
    read_cas_store_in(&dir).unwrap_or_else(|e| {
        let cause = std::error::Error::source(&e)
            .map(|source| format!(" ({source})"))
            .unwrap_or_default();
        panic!(
            "{}: the content-addressed fixtures do not load: {e}{cause}. These fixtures live \
             in this repository, not a submodule, so a failure is a bug — re-create them with \
             `{}` (see crates/chain-capture/RUNBOOK.md, Part 0) rather than editing a file.",
            dir.display(),
            cas_capture_command(network_dir)
        )
    })
}
