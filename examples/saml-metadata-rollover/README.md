# SAML metadata rollover

Run this console to install successive IdP metadata snapshots in one process. The
input belongs to a trusted operator who has already approved each file. Use a
directory controlled by that operator and the original trusted retrieval time
for each file. See the [SP guide](../../docs/saml-sp.md#rotate-approved-metadata-without-restarting-the-sp)
for pinned signature verification and service-provider integration.

From the core checkout, build the branch core and example.

```sh
mvn -Dmaven.test.skip=true -Dmaven.javadoc.skip=true install
mvn -f examples/pom.xml -pl saml-metadata-rollover -am package
java -jar examples/saml-metadata-rollover/target/revetsec-saml-metadata-rollover-1.0.0.jar \
  workforce https://idp.example/saml
```

On standard input, enter one UTC acquisition instant, a space and the absolute
metadata file path. Use the actual timestamps and files from your approved
retrievals. Enter `status` to check whether the current snapshot can be used.
Enter `refresh` to see the UTC time by which to retrieve the next snapshot. This
includes any applicable metadata `cacheDuration` measured from the retrieval time.
An automated scheduler should enforce a minimum interval between fetches even
when a successful retrieval returns an immediately due hint. The `status`
command shows whether the current snapshot is still valid while waiting.
Enter `login` to prepare a real Redirect AuthnRequest using that snapshot. The
console prints only the destination origin and path, then discards the pending
request. Use metadata that permits unsigned Redirect AuthnRequests for this
console's SP configuration.

```text
2026-11-27T14:00:00Z /approved/first.xml
refresh
status
login
2026-11-27T15:00:00Z /approved/replacement.xml
status
login
```

A successful replacement prints `INSTALLED` and an admitted lookup prints
`ACTIVE`. Earlier acquisitions and expired snapshots print `REJECTED`. A file that
cannot be used prints `METADATA REJECTED` with a fixed reason, such as `EXPIRED` or
`ENTITY_NOT_FOUND`. When the metadata lists an endpoint that cannot be used, such as
plain-HTTP logout, the console first prints `ENDPOINTS NOT USED` with the endpoint and the
problem, then installs the snapshot without that endpoint. The
effective deadline is the earlier of the parsed metadata expiry and twelve
hours after retrieval. The console reads each file on request. Check the
retrieval times when repeating this example because age survives a process restart.
