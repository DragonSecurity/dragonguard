# Deliberately bad. A stage named after its image is one Trivy never reports as
# untagged, so losing this detection means the Dockerfile is no longer re-read.
FROM alpine AS alpine
USER 10001
HEALTHCHECK NONE
CMD ["/bin/true"]
