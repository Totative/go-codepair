FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:01d80d3d1362fff08eae215139e7ffc5e4d8b161bab934d78fb383fee339c192
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
