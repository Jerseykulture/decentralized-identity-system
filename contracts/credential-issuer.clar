;; credential-issuer
;; Verifiable Credentials Issuance and Management Contract
;; Handles credential lifecycle, schemas, revocation, and selective disclosure

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u200))
(define-constant err-not-found (err u201))
(define-constant err-already-exists (err u202))
(define-constant err-unauthorized (err u203))
(define-constant err-credential-expired (err u204))
(define-constant err-credential-revoked (err u205))
(define-constant err-invalid-schema (err u206))
(define-constant err-not-issuer (err u207))
(define-constant err-invalid-credential (err u208))

;; Data Variables
(define-data-var credential-id-counter uint u0)
(define-data-var schema-id-counter uint u0)

;; Data Maps
(define-map authorized-issuers
    principal
    {
        name: (string-ascii 50),
        is-active: bool,
        authorized-at: uint,
        credentials-issued: uint
    }
)

(define-map credential-schemas
    uint
    {
        schema-name: (string-ascii 50),
        schema-version: (string-ascii 10),
        created-by: principal,
        created-at: uint,
        is-active: bool
    }
)

(define-map credentials
    uint
    {
        holder: principal,
        issuer: principal,
        schema-id: uint,
        credential-hash: (buff 32),
        issued-at: uint,
        expires-at: (optional uint),
        is-revoked: bool,
        revoked-at: (optional uint)
    }
)

(define-map holder-credentials
    { holder: principal, index: uint }
    uint
)

(define-map holder-credential-count
    principal
    uint
)

(define-map credential-attributes
    { credential-id: uint, attribute-key: (string-ascii 30) }
    {
        attribute-value-hash: (buff 32),
        is-disclosed: bool
    }
)

(define-map revocation-registry
    uint
    {
        revoked-by: principal,
        reason: (string-ascii 100),
        timestamp: uint
    }
)

;; Read-only functions
(define-read-only (is-authorized-issuer (issuer principal))
    (match (map-get? authorized-issuers issuer)
        entry (get is-active entry)
        false
    )
)

(define-read-only (get-issuer-info (issuer principal))
    (map-get? authorized-issuers issuer)
)

(define-read-only (get-credential (credential-id uint))
    (map-get? credentials credential-id)
)

(define-read-only (get-schema (schema-id uint))
    (map-get? credential-schemas schema-id)
)

(define-read-only (get-holder-credential-count (holder principal))
    (default-to u0 (map-get? holder-credential-count holder))
)

(define-read-only (get-holder-credential-at-index (holder principal) (index uint))
    (map-get? holder-credentials { holder: holder, index: index })
)

(define-read-only (is-credential-valid (credential-id uint))
    (let
        (
            (current-height stacks-block-height)
        )
        (match (map-get? credentials credential-id)
            credential
                (and
                    (not (get is-revoked credential))
                    (match (get expires-at credential)
                        expiry (< current-height expiry)
                        true
                    )
                )
            false
        )
    )
)

(define-read-only (get-credential-attribute (credential-id uint) (attribute-key (string-ascii 30)))
    (map-get? credential-attributes { credential-id: credential-id, attribute-key: attribute-key })
)

(define-read-only (get-revocation-info (credential-id uint))
    (map-get? revocation-registry credential-id)
)

;; Private functions
(define-private (increment-credential-id)
    (let
        (
            (current-id (var-get credential-id-counter))
        )
        (var-set credential-id-counter (+ current-id u1))
        current-id
    )
)

(define-private (increment-schema-id)
    (let
        (
            (current-id (var-get schema-id-counter))
        )
        (var-set schema-id-counter (+ current-id u1))
        current-id
    )
)

;; Public functions - Issuer Management
(define-public (authorize-issuer (issuer principal) (name (string-ascii 50)))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (is-none (map-get? authorized-issuers issuer)) err-already-exists)
        
        (map-set authorized-issuers issuer {
            name: name,
            is-active: true,
            authorized-at: stacks-block-height,
            credentials-issued: u0
        })
        (ok true)
    )
)

(define-public (deactivate-issuer (issuer principal))
    (let
        (
            (issuer-info (unwrap! (map-get? authorized-issuers issuer) err-not-found))
        )
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        (map-set authorized-issuers issuer
            (merge issuer-info { is-active: false })
        )
        (ok true)
    )
)

;; Schema Management
(define-public (create-schema (schema-name (string-ascii 50)) (schema-version (string-ascii 10)))
    (let
        (
            (caller tx-sender)
            (new-schema-id (increment-schema-id))
        )
        (asserts! (is-authorized-issuer caller) err-not-issuer)
        
        (map-set credential-schemas new-schema-id {
            schema-name: schema-name,
            schema-version: schema-version,
            created-by: caller,
            created-at: stacks-block-height,
            is-active: true
        })
        (ok new-schema-id)
    )
)

(define-public (deactivate-schema (schema-id uint))
    (let
        (
            (schema (unwrap! (map-get? credential-schemas schema-id) err-not-found))
        )
        (asserts! (is-eq tx-sender (get created-by schema)) err-unauthorized)
        
        (map-set credential-schemas schema-id
            (merge schema { is-active: false })
        )
        (ok true)
    )
)

;; Credential Issuance
(define-public (issue-credential 
    (holder principal) 
    (schema-id uint) 
    (credential-hash (buff 32))
    (expires-at (optional uint))
)
    (let
        (
            (caller tx-sender)
            (new-credential-id (increment-credential-id))
            (issuer-info (unwrap! (map-get? authorized-issuers caller) err-not-issuer))
            (holder-count (get-holder-credential-count holder))
        )
        (asserts! (get is-active issuer-info) err-unauthorized)
        (asserts! (is-some (map-get? credential-schemas schema-id)) err-invalid-schema)
        
        (map-set credentials new-credential-id {
            holder: holder,
            issuer: caller,
            schema-id: schema-id,
            credential-hash: credential-hash,
            issued-at: stacks-block-height,
            expires-at: expires-at,
            is-revoked: false,
            revoked-at: none
        })
        
        (map-set holder-credentials 
            { holder: holder, index: holder-count }
            new-credential-id
        )
        
        (map-set holder-credential-count holder (+ holder-count u1))
        
        (map-set authorized-issuers caller
            (merge issuer-info {
                credentials-issued: (+ (get credentials-issued issuer-info) u1)
            })
        )
        
        (ok new-credential-id)
    )
)

;; Attribute Management
(define-public (add-credential-attribute 
    (credential-id uint)
    (attribute-key (string-ascii 30))
    (attribute-value-hash (buff 32))
    (is-disclosed bool)
)
    (let
        (
            (credential (unwrap! (map-get? credentials credential-id) err-not-found))
        )
        (asserts! (is-eq tx-sender (get issuer credential)) err-unauthorized)
        
        (map-set credential-attributes
            { credential-id: credential-id, attribute-key: attribute-key }
            {
                attribute-value-hash: attribute-value-hash,
                is-disclosed: is-disclosed
            }
        )
        (ok true)
    )
)

(define-public (update-attribute-disclosure 
    (credential-id uint)
    (attribute-key (string-ascii 30))
    (is-disclosed bool)
)
    (let
        (
            (credential (unwrap! (map-get? credentials credential-id) err-not-found))
            (attribute (unwrap! (map-get? credential-attributes 
                { credential-id: credential-id, attribute-key: attribute-key }) err-not-found))
        )
        (asserts! (is-eq tx-sender (get holder credential)) err-unauthorized)
        
        (map-set credential-attributes
            { credential-id: credential-id, attribute-key: attribute-key }
            (merge attribute { is-disclosed: is-disclosed })
        )
        (ok true)
    )
)

;; Revocation
(define-public (revoke-credential (credential-id uint) (reason (string-ascii 100)))
    (let
        (
            (credential (unwrap! (map-get? credentials credential-id) err-not-found))
        )
        (asserts! (is-eq tx-sender (get issuer credential)) err-unauthorized)
        (asserts! (not (get is-revoked credential)) err-credential-revoked)
        
        (map-set credentials credential-id
            (merge credential {
                is-revoked: true,
                revoked-at: (some stacks-block-height)
            })
        )
        
        (map-set revocation-registry credential-id {
            revoked-by: tx-sender,
            reason: reason,
            timestamp: stacks-block-height
        })
        
        (ok true)
    )
)

;; Verification
(define-public (verify-credential (credential-id uint) (credential-hash (buff 32)))
    (let
        (
            (credential (unwrap! (map-get? credentials credential-id) err-not-found))
        )
        (asserts! (is-eq (get credential-hash credential) credential-hash) err-invalid-credential)
        (asserts! (not (get is-revoked credential)) err-credential-revoked)
        
        (match (get expires-at credential)
            expiry (asserts! (< stacks-block-height expiry) err-credential-expired)
            true
        )
        
        (ok true)
    )
)
