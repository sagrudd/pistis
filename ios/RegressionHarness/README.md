# Internal Pistis iOS regression harness

The [qualification contract](../../docs/development/internal-ios-regression.md)
describes the source-only QR, onboarding and biometric tests, their modelled
effects and the remaining native, service and protected-admission gates.

Run `ios/RegressionHarness/run-source-regressions.sh` from the committed
candidate. Its [recipe](recipe.json) is not an approved Expedition task or a
release identity, and the script does not publish status.

For the separately selected INT-07 source pair, run
`ios/RegressionHarness/run-source-regressions.sh --combined-preflight-only IOS_CHECKOUT`
from its clean, reviewed execution checkout. The preflight verifies the selected
iOS checkout and logs the digest of the same recipe bytes used by the roster
guard. Both this mode and the direct combined Python check require clean
checkouts and verify tracked file bytes independently of Git status. The
Python report includes both exact commit and tree identities. The Rust checkout must descend from the pinned source and its
committed changes must stay within the four recipe-wiring files. This mode
exits before product tools. Any combined run still requires approval of the
exact execution checkout and offline resource.
