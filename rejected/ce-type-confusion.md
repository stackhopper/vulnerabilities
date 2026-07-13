# Sandbox evasion via CoreEntitlements type confusion 

## Overview

A type confusion between the ASN.1 `BOOLEAN` and `INTEGER` values in the DER entitlement processing pipeline allows macOS applications to claim boolean entitlements (such as `com.apple.security.app-sandbox`) using `<integer>1</integer>` instead of `<true/>`. On macOS, the entitlement passes all validation stages (`codesign`, both `amfid`'s anomaly detection and `compareToCFRepr` consistency check) and only then, the kernel's entitlement enforcement (`IOTaskHasEntitlement`, `Sandbox.kext`) rejects it due to a stricter DER tag check. 

This, at its core, is about three chained bugs:
* Objective-C's `NSNumber` class hierarchy creates a semantic equivalence (`@1` is equal to `@YES`) that doesn't exist in the DER type system (`INTEGER` isn't equal  to `BOOLEAN`) or in the `CEType` enum (`3` isn't equal to `5`)
* `amfid`  accepting the value and passing it over to the kernel (for it to reject it later)
* Apple-signed services checking an application's entitlements via `SecTaskCopyValueForEntitlement` and comparing the obtained value using `isEqual:@YES` (or `boolValue`, or true-false evaluation), ending up in the Apple service interpreting that a process is sandboxed.

In a nutshell: a process that appears to hold the entitlement from the userspace _perspective_ but is not bound by the corresponding kernel enforcement, threfore yielding a sandbox evasion vulnerability. 

Note: the vulnerability affects the iOS kernel identically, though the iOS App Store delivery path is mitigated by `installd`'s provisioning profile type validation at application install time. 

## Description

### 1. DER Encoding of boolean vs integer

In ASN.1 DER encoding, the following values encoding is computed:

| Type          | Tag byte | Example encoding | Decoded value |
| ------------- | -------- | ---------------- | ------------- |
| BOOLEAN TRUE  | `0x01`   | `01 01 FF`       | true          |
| BOOLEAN FALSE | `0x01`   | `01 01 00`       | false         |
| INTEGER 1     | `0x02`   | `02 01 01`       | 1             |

These are structurally identical (3 bytes each) but have different tag bytes. The DER type system considers them semantically _different_ types.

### 2. Objective-C type coercion

In CoreFoundation, `CFBooleanRef` (`@YES`/`@NO`) and `CFNumberRef` (`@1`/`@0`) are distinct types with different `CFTypeID` values (`21` and `22`, respectively). However, `CFBooleanRef` is basically a wrapper for `NSNumber` - meaning a `CFBooleanRef` can be used anywhere an `NSNumber` is expected, and vice versa. When `[NSNumber isEqual:]` compares them, it compares the **numeric value**, not the type:

```objc
[@YES isEqual:@1]  // returns YES - both have numeric value **1**
[@1 isEqual:@YES]  // returns YES
```

`@YES` is a `CFBooleanRef` (a singleton, `kCFBooleanTrue` with `CFTypeID` 21 assigned to it). `@1` is a `CFNumberRef` (`NSConstantIntegerNumber`, `CFTypeID` 22). They are different types that compare as equal because the "bridge" between them allows `NSNumber`'s comparison logic to treat `CFBooleanRef` as a numeric peer. 

### 3. Entitlements check

The diagram below illustrates how entitlements are checked by `AppleMobileFileIntegrity.kext` (`amfi` from now on) and `Sandbox.kext`; all these phases take the `<integer>1</integer>` payload as valid.

An app's entitlements XML plist is loaded
|_ `codesign` embeds XML (slot 5) and DER (slot 7) in CS
	|_ Binary launched -> XNU loads the app's code signature (CMS blob)
		|_ `AppleMobileFileIntegrity.kext` sends the CMS blob to `amfid` via MIG
			|_ `amfid`'s `compareToCFRepr(DER, XML)` -> Validates consistency
			   `amfid`'s `AMFIUnserializeXML` vs `CFPropertyList` -> Anomaly detection
				|_ Kernel installs DER in process credentials
				    |_ `IOTaskHasEntitlement` -> `der_vm`'s `CEMatchBool(true)` - Enforcement
						|_ `Sandbox.kext` -> `CEElementMatchBool` enforcement
						    |_ `SecTaskCopyValueForEntitlement` does runtime verification 
							     |_ Userland service daemon queries for entitlement

## Root cause analysis

### 1.`codesign` preserves the integer type

`codesign` uses `CESerializeCFDictionary` to create the DER blob from the parsed XML plist. This function checks `CFGetTypeID()` to determine the DER tag as follows:
- `CFBooleanGetTypeID()` -> DER BOOLEAN (tag `0x01`)
- `CFNumberGetTypeID()` -> DER INTEGER (tag `0x02`)

When the XML contains `<integer>1</integer>`, `CFPropertyListCreateWithData` creates a `CFNumberRef`, and `CESerializeCFDictionary` faithfully encodes it as DER `INTEGER` - no normalization occurs.

### 2. amfid `compareToCFRepr` accepts the mismatched value

`amfid`'s `compareToCFRepr`, which is called during `verify_code_directory`, compares the DER-parsed `OSDictionary` against the XML-parsed `CFDictionary` on an element by element basis.

For values, `valuesEqual()` dispatches based on the `OSDictionary` value type:
- `OSBoolean` -> `compareBool()` - pointer-wise comparison against `kCFBooleanTrue` <-> `kCFBooleanFalse`
- `OSNumber` -> `compareNumbers()` 

When the DER has `INTEGER` equal to 1, the `OSDictionary` value is always an `OSNumber(1)`. `valuesEqual` dispatches to `compareNumbers`, which stands as follows:

```
CFNumberIsFloatType(cfValue)          -> 0 (CFBoolean isn't a float())
CFNumberGetByteSize(cfValue)          -> 1 (passes < 9 check)
CFNumberGetValue(cfValue, int64, &v)  -> v = 1 (since CFBoolean -> 1)
Compare: OSNumber.value(1) == CFNumberGetValue(CFBooleanTrue)(1) -> equal;
```

Since `CFBooleanRef` is structurally linked to `NSNumber`, calling `CFNumberGetValue(kCFBooleanTrue, kCFNumberSInt64Type, &v)` is successful and returns `v = 1`. The function doesn't distinguish between a `CFBooleanRef` and a `CFNumberRef` - it reads the numeric value through the `NSNumber` interface. This causes `OSNumber(1)` (from DER `INTEGER`) to match `CFBooleanTrue` (from XML `<true/>`). Thus, `amfid` considers `INTEGER` `1` and `BOOLEAN` `TRUE` as equivalent.

### 3. amfid anomaly detection passes the mismatched value

There's an `amfid` function that seems to be a catch-all for anomalous/non-standard data input that compares the output of `AMFIUnserializeXML` against `CFPropertyListCreateWithData`. Both parsers produce the same _type_ for `<integer>1</integer>` (a number with value 1) and for `<true/>` (boolean true). Since both XML and DER were created from the same source plist, both slots contain `<integer>1</integer>`, and the parser agrees.
### 4. Kernel enforcement 

The kernel's `IOTaskHasEntitlement` calls `amfi`'s `OSEntitlements.queryEntitlementBooleanWithProc`, which uses CoreEntitlements' `CEMatchBool(true)`. `kCEOpMatchBool` (opcode `5`, it would seem to be) in `der_vm_execute_nocopy` at `0x5014` calls `der_decode_boolean` (HLIL below): 

```
ccder_blob_decode_range(blob, expected_tag=0x01) 
```

If the DER element has tag `0x02` (`INTEGER`), `ccder_blob_decode_range` rejects it (tag mismatch). `der_decode_boolean` returns failure. `kCEOpMatchBool` sets `context.is_valid = false`. The query returns `entitlement not matched.`

The conclusion to this is that the kernel strictly requires DER tag `0x01` (`BOOLEAN`) and rejects tag `0x02` (`INTEGER`).

`Sandbox.kext` follows the same path by means of `CEElementMatchBool` -> `CEElementGetBool` -> `der_vm_CEType_from_context`, which checks `CEType == 5` (`BOOLEAN`). `INTEGER` (CEType 3) fails.

### 5. SecTaskCopyValueForEntitlement returns a `CFNumber`

When daemons call `SecTaskCopyValueForEntitlement`, the kernel deserializes the DER to a CFDictionary via `CEQueryContextToCFDictionary` -> `objectForActiveContext`:

- DER tag `0x02` (`INTEGER`) -> CEType 3 -> `[NSNumber numberWithLongLong:value]` -> returns `@1` (`CFNumber`)
- DER tag `0x01` (`BOOLEAN`) -> CEType 5 -> returns `kCFBooleanTrue` (CFBoolean)

The daemon receives `@1` (`CFNumber`), which `[value isEqual:@YES]` evaluates as a `YES` due to the type coercion.

## Proof of Concept

### 1. Sample entitlements (plist)

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <integer>1</integer>
</dict>
</plist>
```

### 2. Results on macOS 15.7.4

Some of the tested values are listed below.

| Entitlement value      | DER tag        | Kernel enforcement | Daemon perception              | Sandboxed? |
| ---------------------- | -------------- | ------------------ | ------------------------------ | ---------- |
| `<true/>`              | 0x01 `BOOLEAN` | Enforced           | `@YES` (`CFBoolean`)           | Yes        |
| `<false/>`             | 0x01 `BOOLEAN` | Not enforced       | `@NO`                          | No         |
| `<integer>1</integer>` | 0x02 `INTEGER` | **Not enforced**   | `@1` (`*isEqual:@YES` = `YES`) | No         |

## Impact

### 1. Sandbox evasion

Technically this bugs allows for sandbox **evasion**, not sandbox escape since the sandbox is never applied - the kernel does not see BOOLEAN `TRUE` for `app-sandbox` (per the wrong DER tag), so the Sandbox kext never enforces restrictions and the process is never sandboxed to begin with - it prevented the sandbox from being enforced while appearing sandboxed to every userspace component that checks entitlements. This means that a macOS application can claim `com.apple.security.app-sandbox = <integer>1</integer>` and run completely unsandboxed - with full filesystem access, network access, and all other capabilities that the App Sandbox normally restricts. Any system component that checks the entitlement via `SecTaskCopyValueForEntitlement` and compares with `isEqual:@YES` (or `boolValue`, or true-false evaluation) will believe the process is sandboxed.

### 1.2. Affected entitlements

Any boolean entitlement checked by the kernel via `IOTaskHasEntitlement` or `CEMatchBool` via `Sandbox.kext` is affected, including but not limited to (and TCC blockage is expected)

- `com.apple.security.app-sandbox`
- `com.apple.security.device.camera` 
- `com.apple.security.device.microphone` 
- `com.apple.security.personal-information.addressbook` 
- `com.apple.security.personal-information.photos-library` 
- `com.apple.security.personal-information.location`
- `com.apple.security.files.downloads.*`
  
### 2. macOS App Store as primary attack surface 

Sandboxing on macOS is not mandatory for general software distribution; it is specifically and only required for Mac App Store distribution. **The only reason all the following criteria do not apply is that the App Store's notarization process recognizes the `<integer>1</integer>` payload as invalid and does not allow Mac App Store app publishing.** 

- **Malware uploaded to the App Store:** An app submitted with `<integer>1</integer>` instead of `<true/>` for `app-sandbox` would appear to comply with the sandbox requirement, if the notarization process accepted it. 
- **Stolen or compromised developer certificates:** Software signed with a valid but compromised Apple Developer certificate that has not been revoked can be distributed outside the App Store (via notarization) with `<integer>1</integer>` entitlements. The implicit trust of notarized software - which users and Gatekeeper treat as ground truth - is undermined because the sandbox isn't actually enforced.

### 3. iOS impact

The iOS App Store process from store to device for a malicious application is mitigated by `installd`'s provisioning profile validation, which performs a DER-level type-strict subset check (`CEContextIsSubset`) at install time. That said, the iOS kernel has the identical enforcement gap. Worth noting that `installd`'s `CEContextIsSubset` performs a strict comparison (`cmp w22, w23`) on `CEType` values (`3` not equal to `5`), and this single ARM instruction protects iOS from this bug.

### Ineligibility criteria

Apple's main points are that macOS sandboxing is optional and mandatory only on App Store-downloaded apps, and that thenotarization and publishing processes caught the integer payload on the entitlement `.plist` file as _non-compliant_, which shows the non-security-focused reason for the automatic notarization denial. The additional `installd` check on iOS was the final decision maker for the Apple Security Bounty's team.

### LLM usage disclaimer

The core idea, initial reverse engineering and PoC were human-made, and all tooling, final PoC and variants search and analysis was done by Opus 4.7 . Spent human time was about 320 hours, and LLM operational spent time was about 60 hours.

## Proof of concept

<a href="https://youtu.be/mmO6KyRfs5I"><img width="766" height="533" alt="Screenshot 2026-07-13 at 4 04 35 PM" src="https://github.com/user-attachments/assets/cf23b1cf-fa91-4a9d-a4c8-5a292fb63e02" /></a>
