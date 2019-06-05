#!/bin/bash

export REGISTRY_DEV=dockerdev.cauca.ca/kube-router IMG_TAG=`git describe --tags`
export "TAG=${REGISTRY_DEV}:${IMG_TAG}"

make clean
make container
docker push $TAG

kube () {
	kubectl --context=dev -n kube-system "$@"
}

kube patch ds kube-router -p '{"spec":{"template":{"spec":{"containers":[{"name":"kube-router","image":"'$TAG'"}]}}}}'
kube delete --grace-period=0 pod $(kube get pod -o json | jq -r '.items[] | select(.spec.nodeName == "cadevkubenode3" and .spec.serviceAccount  == "kube-router") | .metadata.name')
sleep 1
POD=$(kube get pod -o json | jq -r '.items[] | select(.spec.nodeName == "cadevkubenode3" and .spec.serviceAccount  == "kube-router") | .metadata.name')
while ! kube logs $POD -f; do sleep 1; done

#POD=$(kube get pod -o json | jq -r '.items[] | select(.spec.nodeName == "cadevkubenode3" and .spec.serviceAccount  == "kube-router") | .metadata.name')
#kube patch pod $POD -p '{"spec":{"containers":[{"name":"kube-router","image":"'$IMG_TAG'"}]}}'
