# Copyright 2026 The radiusward Authors
# SPDX-License-Identifier: Apache-2.0
#
# The Kafka sink's plug-in for Kubernetes (ADR 0069): the jars of radiusward-sink-kafka-<version>-plugin.zip in
# /plugins/kafka, on top of the radiusward image of the same version. A node that runs the members has that image
# already, so it pulls only the plug-in's layer (~20 MB). The Helm chart runs this image as an init container that
# copies /plugins/kafka/*.jar into the member's plug-in directory (node.export.kafka.enabled).
#
# Build context: the unpacked zip.
#   mkdir -p build/kafka-plugin && unzip sinks/kafka/target/radiusward-sink-kafka-*-plugin.zip -d build/kafka-plugin
#   docker build -f deploy/docker/kafka-plugin.Dockerfile --build-arg BASE=radiusward:dev \
#     -t radiusward-sink-kafka:dev build/kafka-plugin
ARG BASE=radiusward:dev
FROM ${BASE}
COPY . /plugins/kafka/
