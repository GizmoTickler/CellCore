# Privacy

CellCore runs on your own modem and sends nothing to its authors. This page
covers the one feature that hands data to a third party on purpose: the
speed test.

## Assurance history

The assurance views reuse existing gateway transport results. Opening a
view sends no additional checks to outside services. The daemon holds at
most 16 incident summaries and 64 transitions in memory, cleared on process
restart. Authenticated readers, including monitoring tokens, can see path
status, timing, incident IDs, nearby event IDs and change counters, but these endpoints do
not include subscriber identifiers, target addresses or raw logs.

## Speed test

You start every speed test yourself, from the console, the Overview page or
`cellctl speedtest`. CellCore never runs them on a schedule.

- **Cloudflare** (the default): the test downloads from and uploads to
  `speed.cloudflare.com`. Cloudflare sees your public IP address as it does
  for any request; see Cloudflare's privacy policy.
- **M-Lab** (Measurement Lab, NDT7): the test runs against the nearest M-Lab
  server. M-Lab **publishes every test's results as open data, including the
  public IP address the test came from**, the time of the test and the
  measured performance, and keeps them indefinitely. CellCore sends only its
  name and version as client metadata (`client_name=cellcore`,
  `client_version`, and a `cellcore/<version> ndt7` User-Agent). It sends no
  hardware identifiers, service-plan details or radio measurements. CellCore
  runs at most 40 M-Lab tests a day, per M-Lab's acceptable use policy.
  M-Lab's privacy policy, including how to exercise GDPR rights over
  published test data, is at <https://www.measurementlab.net/privacy/>;
  its acceptable use policy is at <https://www.measurementlab.net/aup/>.

Results are also kept on the modem (`/etc/cellcore/speedtest_history.json`,
the last 50 runs) and can be cleared from the Speed test page.
