FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:a3acbf732e5ccabb15229fe9c4e855e92713a0a52346567a6fa10f38cf6e192e
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
