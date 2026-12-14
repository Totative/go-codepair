FROM gcr.io/oss-fuzz-base/base-builder-go:v1@sha256:7c0be462fbbc00d0ae42c413b263b489b335d05972181328ac1f7e4ccdf30403
COPY . $SRC/go-codepair
WORKDIR $SRC/go-codepair
COPY .clusterfuzzlite/build.sh $SRC/build.sh
