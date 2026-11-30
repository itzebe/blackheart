# POLYMESH-BH-02 — Source references

Latest published release: `v8.2.1`, commit
`f304ddc9675239deb3c81b5f6f8b98fb9d0260a1`. Also present on `develop` commit
`5823de6d7c640934d2a1520144aa414c361a5cc8` (`5823de6`). The code is identical in both;
the line numbers below are from `v8.2.1`.

## 1. The extrinsic

`pallets/identity/src/lib.rs:698-710`:

```rust
// Manage generic authorizations
/// Adds an authorization.
#[pallet::weight(<T as Config>::WeightInfo::add_authorization_full::<T::AccountId>(&data))]
#[pallet::call_index(10)]
pub fn add_authorization(
    origin: OriginFor<T>,
    target: Signatory<T::AccountId>,
    data: AuthorizationData<T::AccountId>,
    expiry: Option<T::Moment>,
) -> DispatchResult {
    Self::base_add_authorization(origin, target, data, expiry)?;
    Ok(())
}
```

## 2. The missing role check

`pallets/identity/src/auth.rs:30-49`:

```rust
pub(crate) fn base_add_authorization(
    origin: T::RuntimeOrigin,
    target: Signatory<T::AccountId>,
    authorization_data: AuthorizationData<T::AccountId>,
    expiry: Option<T::Moment>,
) -> Result<u64, DispatchError> {
    let from_did = Self::ensure_perms(origin)?;
    if let AuthorizationData::JoinIdentity(perms)
    | AuthorizationData::RotatePrimaryKeyToSecondary(perms) = &authorization_data
    {
        Self::ensure_perms_length_limited(perms)?;
    }

    Ok(Self::add_auth(
        from_did,
        target,
        authorization_data,
        expiry,
    )?)
}
```

`ensure_perms` (`pallets/identity/src/keys.rs:736-738`) returns the caller's DID after the
generic call-permission check. It does not require the caller to be the primary key:

```rust
/// Ensure `origin` is signed and permissioned for this call, returning its DID.
pub fn ensure_perms(origin: T::RuntimeOrigin) -> Result<IdentityId, DispatchError> {
    Self::ensure_origin_call_permissions(origin).map(|x| x.primary_did)
}
```

## 3. The authorization records only the DID

`pallets/identity/src/auth.rs:69-78`:

```rust
let auth = Authorization {
    authorization_data: authorization_data.clone(),
    authorized_by: from,
    expiry,
    auth_id: new_auth_id,
    count: T::MaxAuthRetries::get() as u32,
};

Authorizations::<T>::insert(target.clone(), new_auth_id, auth);
AuthorizationsGiven::<T>::insert(from, new_auth_id, target.clone());
```

`authorized_by` is the DID, so the acceptance path cannot distinguish a primary-key issuer
from a secondary-key issuer.

## 4. The acceptance path

`pallets/identity/src/keys.rs:364-379`:

```rust
pub(crate) fn base_rotate_primary_key_to_secondary(
    origin: T::RuntimeOrigin,
    rotation_auth_id: u64,
) -> DispatchResult {
    let new_primary_key = ensure_signed(origin)?;
    let new_primary_key_signer = Signatory::Account(new_primary_key.clone());
    Self::accept_auth_with(
        &new_primary_key_signer,
        rotation_auth_id,
        |data, target_did| {
            let perms = extract_auth!(data, RotatePrimaryKeyToSecondary(p));

            Self::common_rotate_primary_key(target_did, new_primary_key, Some(perms))
        },
    )
}
```

`pallets/identity/src/keys.rs:296-330` (abridged):

```rust
pub fn common_rotate_primary_key(
    target_did: IdentityId,
    new_primary_key: T::AccountId,
    new_permissions: Option<Permissions>,
) -> DispatchResult {
    let old_primary_key =
        Self::get_primary_key(target_did).ok_or(Error::<T>::InvalidAccountKey)?;

    // ... checks that the new key is unlinked or a secondary key of target_did ...

    if new_permissions.is_none() {
        Self::ensure_key_unlinkable_from_did(&old_primary_key)?;
    }

    // Replace primary key of the owner that initiated key rotation.
    let key_record = KeyRecord::PrimaryKey(target_did);
    // ... writes the new primary key and optionally the old key as a secondary ...
}
```

## 5. The intended primary-only boundary

`pallets/identity/src/lib.rs` and `keys.rs` use `ensure_primary_key` for the direct
key-management extrinsics:

- `add_secondary_keys_with_authorization` (`lib.rs:792` → `keys.rs:445`)
- `set_secondary_key_permissions` (`lib.rs:806` → `keys.rs:383`)
- `remove_secondary_keys` (`lib.rs:822` → `keys.rs:410`)
- `freeze_secondary_keys` / `unfreeze_secondary_keys` (`lib.rs:683/690` → `keys.rs:570`)

`ensure_primary_key` (`keys.rs:691-703`):

```rust
pub fn ensure_primary_key(
    origin: T::RuntimeOrigin,
) -> Result<(T::AccountId, IdentityId), DispatchError> {
    let sender = ensure_signed(origin)?;
    let key_rec = KeyRecords::<T>::get(&sender)
        .ok_or(pallet_permissions::Error::<T>::UnauthorizedCaller)?;
    let did = key_rec.is_primary_key().ok_or(Error::<T>::KeyNotAllowed)?;
    ensure!(
        !Self::is_did_locked(did),
        Error::<T>::UnauthorizedCallerDidInactive
    );
    Ok((sender, did))
}
```

The authorization path does not use this check for `JoinIdentity`/`RotatePrimaryKey*`.

## 6. The specification's invariant

`docs/spec/02-permissions.md`, §6:

> "When adding a new 'identity administration' extrinsic, decide explicitly whether secondary
> keys may call it; default to primary-only for anything that changes the key set or
> permissions (a secondary key must never be able to escalate its own permissions)."

`docs/spec/02-permissions.md`, §9 checklist:

> "- [ ] No path grants a secondary key the ability to modify its own or others' permissions."

`docs/spec/01-identity-keys.md` extrinsic table:

> "| `add_authorization(10)` | any permissioned key of issuer DID | create an authorization |"

The table documents the callable-by-any-permissioned-key behavior; the invariant requires that
this not become a permission escalation. The code enforces the invariant for the direct
key-management extrinsics but not for the authorization payloads.

## 7. The pre-existing test that proves the intended boundary

`pallets/runtime/tests/src/identity_test.rs:231-264`:

```rust
fn only_primary_key_can_add_secondary_key_permissions_with_externalities() {
    let alice = User::new(Sr25519Keyring::Alice);
    let bob = User::new_with(alice.did, Sr25519Keyring::Bob);
    let charlie = User::new_with(alice.did, Sr25519Keyring::Charlie);

    add_secondary_key(alice.did, charlie.acc());
    add_secondary_key(alice.did, bob.acc());

    let set = |by: User, to: User, perms| {
        Identity::set_secondary_key_permissions(by.origin(), to.acc(), perms)
    };

    assert_ok!(set(alice, bob, Permissions::empty()));
    assert_ok!(set(alice, charlie, Permissions::empty()));

    // Bob tries to get better permission by himself at `alice` Identity.
    assert_noop!(set(bob, bob, Permissions::default()), Error::KeyNotAllowed);
    ...
}
```

Bob cannot change permissions through the direct path, but BH-02 shows he can rotate the
primary key through `add_authorization` when he holds that one permission.
