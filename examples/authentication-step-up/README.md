# Confirm an action after fresh authentication

After [installing the test kit](../README.md#build-with-maven), run `mvn -f examples/authentication-step-up/pom.xml clean verify`. The application helper `ActionApproval` holds a short-lived decision for a single action. The fixture uses a local issuer and synthetic identities.

Validate the incoming credential and scope before returning a challenge. Accept only the expected resource, scheme and authentication requirements. Require one interactive login in the same browser. Check the resulting issuer, subject, signed authentication context and authentication time, including the requested age limit. Tie the decision to the exact new credential. A refreshed token or another session for the same user cannot substitute.

Require explicit confirmation, recheck current authority and freshness and consume once. Logout, suspension and permission changes must close the pending action. The test keeps the decision and effect under one lock. A deployment needs an atomic action transaction, one-use browser state, CSRF protection and a locally trusted source of authentication evidence. The self-issued OAuth example cannot supply a new authentication event.

The example takes the shortest configured maximum age. For a positive limit, an authentication event at the age limit is too old. An age of zero requests an interactive login. The example then accepts only a signed event later than the local start instant and no later than the callback. A same-second event is ambiguous. The user has a separate 20 seconds to confirm, with the original positive age requirement still in force. Keep clocks aligned and choose the age and confirmation windows for your application.

## Check failure paths

The example requires a healthy validator and a confirmed pending-store write before releasing the redirect. An unavailable key service raises an infrastructure failure. An unconfirmed write ends the attempt. A second challenge or prompt closes the original attempt. Never proceed on a missing event, a different authentication context or an old token.

The core integration profile compiles this example's approval code and the test-only bridge in `src/it`. It drives a fresh prompt with the pinned local Node provider, compares the new event with the first login and uses the resulting access credential to confirm the operation once.
