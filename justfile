set positional-arguments

# Inherit the host's configured build concurrency.
cargo +args:
    ionice -c 3 cargo "$@"

# Run the full native and browser-target feature matrix.
check:
    ionice -c 3 bash scripts/ci.sh

# Record a passing check for the clean committed tree.
gate:
    bash scripts/admission.sh gate

# Print the first line an independent reviewer must put in the review report.
review-input:
    bash scripts/admission.sh review-input
