;; identity-registry
;; Decentralized Identity Registry Contract
;; Manages DIDs, cryptographic keys, and identity recovery mechanisms

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-key (err u104))
(define-constant err-recovery-not-active (err u105))
(define-constant err-invalid-guardian (err u106))
(define-constant err-recovery-period-not-elapsed (err u107))

;; Data Variables
(define-data-var did-counter uint u0)

;; Data Maps
(define-map identities
    principal
    {
        did: (string-ascii 64),
        public-key: (buff 33),
        created-at: uint,
        updated-at: uint,
        is-active: bool,
        recovery-address: (optional principal)
    }
)

(define-map did-to-principal
    (string-ascii 64)
    principal
)

(define-map identity-keys
    { owner: principal, key-id: uint }
    {
        key-type: (string-ascii 20),
        public-key: (buff 33),
        added-at: uint,
        is-active: bool
    }
)

(define-map key-counter
    principal
    uint
)

(define-map recovery-requests
    principal
    {
        new-owner: principal,
        initiated-at: uint,
        guardian-approvals: uint,
        is-executed: bool
    }
)

(define-map recovery-guardians
    { owner: principal, guardian: principal }
    { approved: bool, added-at: uint }
)

(define-map guardian-count
    principal
    uint
)

;; Read-only functions
(define-read-only (get-identity (user principal))
    (map-get? identities user)
)

(define-read-only (get-did-owner (did (string-ascii 64)))
    (map-get? did-to-principal did)
)

(define-read-only (get-identity-key (owner principal) (key-id uint))
    (map-get? identity-keys { owner: owner, key-id: key-id })
)

(define-read-only (get-key-count (owner principal))
    (default-to u0 (map-get? key-counter owner))
)

(define-read-only (get-recovery-request (owner principal))
    (map-get? recovery-requests owner)
)

(define-read-only (is-guardian (owner principal) (guardian principal))
    (match (map-get? recovery-guardians { owner: owner, guardian: guardian })
        entry (get approved entry)
        false
    )
)

(define-read-only (get-guardian-count (owner principal))
    (default-to u0 (map-get? guardian-count owner))
)

;; Private functions
(define-private (generate-did (user principal))
    (let
        (
            (current-counter (var-get did-counter))
        )
        (var-set did-counter (+ current-counter u1))
        (concat "did:stacks:" (principal-to-ascii user))
    )
)

(define-private (principal-to-ascii (user principal))
    "generated-did-identifier"
)

;; Public functions
(define-public (register-identity (public-key (buff 33)))
    (let
        (
            (caller tx-sender)
            (did (generate-did caller))
            (current-height stacks-block-height)
        )
        (asserts! (is-none (map-get? identities caller)) err-already-exists)
        (asserts! (> (len public-key) u0) err-invalid-key)
        
        (map-set identities caller {
            did: did,
            public-key: public-key,
            created-at: current-height,
            updated-at: current-height,
            is-active: true,
            recovery-address: none
        })
        
        (map-set did-to-principal did caller)
        (ok did)
    )
)

(define-public (add-key (key-type (string-ascii 20)) (public-key (buff 33)))
    (let
        (
            (caller tx-sender)
            (current-count (get-key-count caller))
            (new-key-id (+ current-count u1))
        )
        (asserts! (is-some (map-get? identities caller)) err-not-found)
        (asserts! (> (len public-key) u0) err-invalid-key)
        
        (map-set identity-keys 
            { owner: caller, key-id: new-key-id }
            {
                key-type: key-type,
                public-key: public-key,
                added-at: stacks-block-height,
                is-active: true
            }
        )
        
        (map-set key-counter caller new-key-id)
        (ok new-key-id)
    )
)

(define-public (rotate-key (new-public-key (buff 33)))
    (let
        (
            (caller tx-sender)
            (identity (unwrap! (map-get? identities caller) err-not-found))
        )
        (asserts! (> (len new-public-key) u0) err-invalid-key)
        
        (map-set identities caller
            (merge identity {
                public-key: new-public-key,
                updated-at: stacks-block-height
            })
        )
        (ok true)
    )
)

(define-public (deactivate-key (key-id uint))
    (let
        (
            (caller tx-sender)
            (key (unwrap! (map-get? identity-keys { owner: caller, key-id: key-id }) err-not-found))
        )
        (map-set identity-keys
            { owner: caller, key-id: key-id }
            (merge key { is-active: false })
        )
        (ok true)
    )
)

(define-public (add-recovery-guardian (guardian principal))
    (let
        (
            (caller tx-sender)
            (current-count (get-guardian-count caller))
        )
        (asserts! (is-some (map-get? identities caller)) err-not-found)
        (asserts! (not (is-eq caller guardian)) err-invalid-guardian)
        
        (map-set recovery-guardians
            { owner: caller, guardian: guardian }
            { approved: true, added-at: stacks-block-height }
        )
        
        (map-set guardian-count caller (+ current-count u1))
        (ok true)
    )
)

(define-public (initiate-recovery (current-owner principal) (new-owner principal))
    (let
        (
            (caller tx-sender)
        )
        (asserts! (is-guardian current-owner caller) err-unauthorized)
        (asserts! (is-some (map-get? identities current-owner)) err-not-found)
        
        (map-set recovery-requests current-owner {
            new-owner: new-owner,
            initiated-at: stacks-block-height,
            guardian-approvals: u1,
            is-executed: false
        })
        (ok true)
    )
)

(define-public (approve-recovery (owner principal))
    (let
        (
            (caller tx-sender)
            (request (unwrap! (map-get? recovery-requests owner) err-recovery-not-active))
        )
        (asserts! (is-guardian owner caller) err-unauthorized)
        (asserts! (not (get is-executed request)) err-recovery-not-active)
        
        (map-set recovery-requests owner
            (merge request {
                guardian-approvals: (+ (get guardian-approvals request) u1)
            })
        )
        (ok true)
    )
)

(define-public (execute-recovery (current-owner principal))
    (let
        (
            (request (unwrap! (map-get? recovery-requests current-owner) err-recovery-not-active))
            (identity (unwrap! (map-get? identities current-owner) err-not-found))
            (new-owner (get new-owner request))
            (min-approvals u2)
            (recovery-period u144)
        )
        (asserts! (not (get is-executed request)) err-recovery-not-active)
        (asserts! (>= (get guardian-approvals request) min-approvals) err-unauthorized)
        (asserts! (>= (- stacks-block-height (get initiated-at request)) recovery-period) err-recovery-period-not-elapsed)
        
        (map-delete identities current-owner)
        (map-set identities new-owner identity)
        
        (map-set recovery-requests current-owner
            (merge request { is-executed: true })
        )
        (ok true)
    )
)

(define-public (update-identity-status (is-active bool))
    (let
        (
            (caller tx-sender)
            (identity (unwrap! (map-get? identities caller) err-not-found))
        )
        (map-set identities caller
            (merge identity {
                is-active: is-active,
                updated-at: stacks-block-height
            })
        )
        (ok true)
    )
)

(define-public (set-recovery-address (recovery-addr principal))
    (let
        (
            (caller tx-sender)
            (identity (unwrap! (map-get? identities caller) err-not-found))
        )
        (map-set identities caller
            (merge identity {
                recovery-address: (some recovery-addr),
                updated-at: stacks-block-height
            })
        )
        (ok true)
    )
)
