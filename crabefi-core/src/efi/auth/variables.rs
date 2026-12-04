//! Secure Boot Variable Management
//!
//! This module handles the Secure Boot key databases and provides
//! functions for managing authenticated variables.

use alloc::vec::Vec;

use crabefi_efi_types::{
    authentication::{EfiSignatureList, EfiTime, SignatureIterator, SignatureListIterator},
    constant_time_eq,
    secure_boot::{EFI_CERT_SHA256_GUID, EFI_CERT_X509_GUID, EFI_CERT_X509_SHA256_GUID},
};

use super::AuthError;

// ============================================================================
// Secure Boot Key Database
// ============================================================================

/// Maximum size for a single key database
const MAX_KEY_DB_SIZE: usize = 64 * 1024; // 64 KB

/// Secure Boot key database entry
#[derive(Clone)]
pub struct KeyDatabaseEntry {
    /// Certificate type GUID (as raw bytes)
    pub cert_type: [u8; 16],
    /// Certificate/signature data
    pub data: Vec<u8>,
    /// Owner GUID (as raw bytes)
    pub owner: [u8; 16],
}

/// Secure Boot key database
pub struct KeyDatabase {
    /// Database entries
    entries: Vec<KeyDatabaseEntry>,
    /// Last modification timestamp
    timestamp: EfiTime,
    /// False after a load failed part-way; see [`Self::is_complete`].
    complete: bool,
}

impl KeyDatabase {
    /// Create a new empty key database
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            timestamp: EfiTime::zero(),
            complete: true,
        }
    }

    /// Whether the entries are the whole stored database. An incomplete dbx
    /// may lack revocations, so it must not be taken to revoke only these.
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Record that the stored database could not be loaded in full.
    pub fn set_incomplete(&mut self) {
        self.complete = false;
    }

    /// Check if the database is empty
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Get the number of entries
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Get the last modification timestamp
    pub fn timestamp(&self) -> &EfiTime {
        &self.timestamp
    }

    /// Update the timestamp
    pub fn set_timestamp(&mut self, timestamp: EfiTime) {
        self.timestamp = timestamp;
    }

    /// Clear all entries
    pub fn clear(&mut self) {
        self.entries.clear();
        self.complete = true;
    }

    /// Add an entry to the database
    pub fn add_entry(&mut self, entry: KeyDatabaseEntry) -> Result<(), AuthError> {
        // Check size limit
        let current_size: usize = self.entries.iter().map(|e| e.data.len()).sum();
        if current_size + entry.data.len() > MAX_KEY_DB_SIZE {
            return Err(AuthError::BufferTooSmall);
        }

        self.entries.push(entry);
        Ok(())
    }

    /// Parse and load entries from a signature list blob. On error the
    /// entries loaded so far stay and the database is marked incomplete.
    pub fn load_from_signature_lists(&mut self, data: &[u8]) -> Result<(), AuthError> {
        self.add_signature_lists(data)
            .inspect_err(|_| self.set_incomplete())
    }

    fn add_signature_lists(&mut self, data: &[u8]) -> Result<(), AuthError> {
        if !crabefi_efi_types::authentication::validate_signature_database(data) {
            return Err(AuthError::InvalidSignatureList);
        }
        for (list, list_data) in SignatureListIterator::new(data) {
            for (owner, sig_data) in SignatureIterator::new(list, list_data) {
                let entry = KeyDatabaseEntry {
                    cert_type: list.signature_type,
                    data: sig_data.to_vec(),
                    owner,
                };
                self.add_entry(entry)?;
            }
        }
        Ok(())
    }

    /// Serialize the database to signature list format
    pub fn to_signature_lists(&self) -> Vec<u8> {
        let mut result = Vec::new();

        // Group entries by certificate type
        let x509_guid = EFI_CERT_X509_GUID;
        let sha256_guid = EFI_CERT_SHA256_GUID;

        let mut x509_entries: Vec<&KeyDatabaseEntry> = Vec::new();
        let mut sha256_entries: Vec<&KeyDatabaseEntry> = Vec::new();
        let mut other_entries: Vec<&KeyDatabaseEntry> = Vec::new();

        for entry in &self.entries {
            if entry.cert_type == x509_guid {
                x509_entries.push(entry);
            } else if entry.cert_type == sha256_guid {
                sha256_entries.push(entry);
            } else {
                other_entries.push(entry);
            }
        }

        // Serialize X.509 certificates (variable size, one list per cert)
        for entry in x509_entries {
            let at = result.len();
            result.resize(at + EfiSignatureList::x509_size(entry.data.len()), 0);
            EfiSignatureList::write_x509(&mut result[at..], &entry.owner, &entry.data)
                .expect("sized above");
        }

        // Serialize SHA-256 hashes (fixed size, can be in one list)
        if !sha256_entries.is_empty() {
            let sig_size = 16 + 32; // Owner GUID + SHA-256 hash
            let list_size = EfiSignatureList::HEADER_SIZE + sha256_entries.len() * sig_size;

            // Write EFI_SIGNATURE_LIST header
            result.extend_from_slice(&sha256_guid);
            result.extend_from_slice(&(list_size as u32).to_le_bytes());
            result.extend_from_slice(&0u32.to_le_bytes()); // signature_header_size
            result.extend_from_slice(&(sig_size as u32).to_le_bytes());

            // Write signatures
            for entry in sha256_entries {
                result.extend_from_slice(&entry.owner);
                // Ensure exactly 32 bytes for SHA-256
                if entry.data.len() >= 32 {
                    result.extend_from_slice(&entry.data[..32]);
                } else {
                    result.extend_from_slice(&entry.data);
                    result.resize(result.len() + 32 - entry.data.len(), 0);
                }
            }
        }

        // Serialize other certificate types
        for entry in other_entries {
            let sig_size = (16 + entry.data.len()) as u32;
            let list_size = (EfiSignatureList::HEADER_SIZE + sig_size as usize) as u32;

            result.extend_from_slice(&entry.cert_type);
            result.extend_from_slice(&list_size.to_le_bytes());
            result.extend_from_slice(&0u32.to_le_bytes());
            result.extend_from_slice(&sig_size.to_le_bytes());
            result.extend_from_slice(&entry.owner);
            result.extend_from_slice(&entry.data);
        }

        result
    }

    /// Find an X.509 certificate in the database
    pub fn find_x509_certificate(&self, cert_data: &[u8]) -> Option<&KeyDatabaseEntry> {
        let x509_guid = EFI_CERT_X509_GUID;
        self.entries
            .iter()
            .find(|e| e.cert_type == x509_guid && e.data == cert_data)
    }

    /// Check if a SHA-256 hash is in the database
    ///
    /// Uses constant-time comparison to prevent timing side-channel attacks
    /// that could leak information about which hashes are in the database.
    pub fn contains_sha256_hash(&self, hash: &[u8; 32]) -> bool {
        let sha256_guid = EFI_CERT_SHA256_GUID;
        self.entries.iter().any(|e| {
            e.cert_type == sha256_guid
                && e.data.len() >= 32
                && constant_time_eq(&e.data[..32], hash)
        })
    }

    /// Check for an EFI_CERT_X509_SHA256 entry with this TBSCertificate hash.
    ///
    /// TimeOfRevocation is ignored: without dbt timestamp support every
    /// listed certificate is revoked, which is the spec's no-timestamp case.
    pub fn contains_x509_tbs_sha256(&self, hash: &[u8; 32]) -> bool {
        self.entries.iter().any(|e| {
            e.cert_type == EFI_CERT_X509_SHA256_GUID
                && e.data.len() == 48
                && constant_time_eq(&e.data[..32], hash)
        })
    }

    /// Get all SHA-256 hash entries in the database
    pub fn sha256_hashes(&self) -> impl Iterator<Item = &[u8]> {
        let sha256_guid = EFI_CERT_SHA256_GUID;
        self.entries
            .iter()
            .filter(move |e| e.cert_type == sha256_guid)
            .map(|e| e.data.as_slice())
    }

    /// Whether an X.509 entry holds a certificate with this TBSCertificate.
    /// The rest is not compared: one certificate has several encodings that
    /// verify (RSA signature one octet short, outer signatureAlgorithm with or
    /// without NULL parameters).
    pub fn contains_x509_tbs(&self, tbs: &[u8]) -> bool {
        self.x509_certificates().any(|certificate| {
            crabefi_pkcs7::x509::Certificate::parse(certificate)
                .is_ok_and(|parsed| parsed.tbs == tbs)
        })
    }

    /// Get all X.509 certificates in the database
    pub fn x509_certificates(&self) -> impl Iterator<Item = &[u8]> {
        let x509_guid = EFI_CERT_X509_GUID;
        self.entries
            .iter()
            .filter(move |e| e.cert_type == x509_guid)
            .map(|e| e.data.as_slice())
    }
}

impl Default for KeyDatabase {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Secure Boot State Management
// ============================================================================

use spin::Mutex;

/// Global Platform Key (PK) database
static PK_DATABASE: Mutex<KeyDatabase> = Mutex::new(KeyDatabase::new());

/// Global Key Exchange Key (KEK) database  
static KEK_DATABASE: Mutex<KeyDatabase> = Mutex::new(KeyDatabase::new());

/// Global allowed signature database (db)
static DB_DATABASE: Mutex<KeyDatabase> = Mutex::new(KeyDatabase::new());

/// Global forbidden signature database (dbx)
static DBX_DATABASE: Mutex<KeyDatabase> = Mutex::new(KeyDatabase::new());

/// Get a reference to the PK database
pub fn pk_database() -> spin::MutexGuard<'static, KeyDatabase> {
    PK_DATABASE.lock()
}

/// Get a reference to the KEK database
pub fn kek_database() -> spin::MutexGuard<'static, KeyDatabase> {
    KEK_DATABASE.lock()
}

/// Get a reference to the db database
pub fn db_database() -> spin::MutexGuard<'static, KeyDatabase> {
    DB_DATABASE.lock()
}

/// Get a reference to the dbx database
pub fn dbx_database() -> spin::MutexGuard<'static, KeyDatabase> {
    DBX_DATABASE.lock()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x509_tbs_sha256_entries_are_found_by_hash() {
        let hash = [0x5a; 32];
        let mut list = Vec::new();
        list.extend_from_slice(&EFI_CERT_X509_SHA256_GUID);
        list.extend_from_slice(&(28u32 + 64).to_le_bytes());
        list.extend_from_slice(&0u32.to_le_bytes());
        list.extend_from_slice(&64u32.to_le_bytes());
        list.extend_from_slice(&[0; 16]); // owner
        list.extend_from_slice(&hash);
        list.extend_from_slice(&[0; 16]); // TimeOfRevocation
        let mut dbx = KeyDatabase::new();
        dbx.load_from_signature_lists(&list).unwrap();
        assert!(dbx.contains_x509_tbs_sha256(&hash));
        assert!(!dbx.contains_x509_tbs_sha256(&[0xa5; 32]));
        assert!(!dbx.contains_sha256_hash(&hash));
    }

    #[test]
    fn malformed_inventory_is_not_silently_accepted_as_empty() {
        let mut db = KeyDatabase::new();
        assert_eq!(
            db.load_from_signature_lists(&[1, 2, 3]),
            Err(AuthError::InvalidSignatureList)
        );
        assert!(db.is_empty());
    }
}
