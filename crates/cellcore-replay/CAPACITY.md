# Passive capacity and holdout scoring

Run `cargo run --locked -p cellcore-replay -- score tests/fixtures/v7/capacity-holdout.json`.
The fixture is synthetic. This command cannot train, enable, or promote a forecast.

## Rate evidence

The no-std model holds at most 16 cell/direction contexts per authoritative
generation. Replace the bank on generation change. The caller must supply
valid counter deltas, independently established sustained demand, rank,
offload and thermal posture, and timestamped scheduling evidence. Missing
or reset counters are null. Delivered counter rate is not application goodput.
Five contiguous 1-2 second load-qualified intervals with a fresh schedule
inside each interval yield a median and observed min/max, not a confidence
interval. Rank and offload transitions restart learning. These thresholds
are candidate policy, not calibration. The daemon and SSE expose cached
counter evidence only, not a qualified sustainable rate or forecast.

## Predeclared label and split

Score one device per file. Schema 1 requires trainingEndS and 1-4096 incidents
in chronological order per direction (down/up). Each incident has a positive
id, startS strictly after the training cutoff, positive currentBps at issue,
predictedBps (null for abstention), basis and exactly 30 futureBps entries.
Use one nonoverlapping 30-second window per incident per direction. Keep whole
incidents out of training, freeze predictions before collecting outcomes and
independently audit ID provenance and split boundaries. The tool rejects
duplicate IDs per direction and overlapping windows; it cannot prove provenance.

Each entry is an independently measured one-second interval beginning at
issue + index seconds. Only independentCapacity with 30 non-null values
is labeled. demandOnly does not qualify. The continuous target is the lowest
maximum over all contiguous ten-second windows. A positive means this target
is at most 75% of currentBps. Use the same cutoff for the predicted target.
Lead is seconds to the first qualifying window start, not its confirmation.

## Interpretation

Coverage is matched predictions / labeled incidents. Median absolute errors
compare exactly those predictions with currentBps persistence on the same
windows. Positive abstentions count as missed in recall. False alarms per
scored day normalize by matched 30-second windows only, not elapsed device
uptime. None means undefined. This is descriptive, not field evidence.
Do not promote without independent holdouts, uncertainty analysis, adequate
positive and negative counts, precision, recall and matched-coverage gain.

The coverage95, precision95 and recall95 fields are two-sided 95% Wilson
score intervals without continuity correction. The denominators are labeled
incidents, predicted positives and labeled positives respectively. Undefined
denominators yield None. The intervals assume independent incidents and do
not account for clustering or biased label collection. demandOnly counts
excluded traffic-only rows; incomplete counts independent labels with gaps.
Neither category counts toward negatives or denominator minimums.
