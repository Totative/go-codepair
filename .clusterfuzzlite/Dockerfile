FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:79244ddd8589062c056e5b46fe9de864b2a17cb42c34218b20237e04f1781ec7
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
