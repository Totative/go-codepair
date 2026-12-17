FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:15e90944c23dd299ab12d3f658862f3353062907536873f462306ea22aaf6d1f
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
