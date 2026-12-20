# Anonymized experience note on Android legacy client comment targets vs. re-signed launch comparison

Status: fix task complete; records reusable methods and verification boundaries.

## Scenario

A legacy Android video client shows a comment count on image-text posts but no comment body, and some portrait videos close the page when switching to fullscreen. The fix task was carried out on an authorized physical phone; the original sample and the old candidate were kept.

## Reusable findings

A visible comment count does not equal a valid comment target. When parsing of a legacy-format card fails, the comment branch may carry an invalid business ID, while the same native dynamic extension still holds a usable business identity. First confirm that the content identity matches, the business ID is positive, and its type maps to existing client semantics, then reuse the native comment component; an explicit server comment URI should retain priority. Unknown, conflicting, cross-content, or overflow inputs must not be forced to complete.

Web fallback introduces additional failures. Mobile web pages may redirect, and HTTP 200 does not guarantee the expected declared metadata. Record the response status and limited structural information, but prefer the native business fields already received.

Launch failures after a business patch need a signature comparison that does not change business code. A comparison matching the original signature format helps narrow container/initialization hypotheses; it cannot by itself prove that a particular native library is the primary cause. A process that briefly survives at the first prompt also cannot be counted as a passing recommended-home-page launch.

## Verification and boundaries

The two given samples of the final build were accepted by the user on the real device and linked to the correct content and comment business targets. Parse/type-context regression, original-class retention, signature/alignment, and install hash were recorded separately. Fix acceptance covers only this build, this phone, and the given samples; the original failure encoding and the first caller of the historical native error remain UNKNOWN.

This record contains no real domains, content IDs, accounts, phone serial numbers, local paths, signing keys, original APKs, or original phone logs.
