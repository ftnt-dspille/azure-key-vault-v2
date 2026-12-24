---
title: "Azure Key Vault v2: evidence"
weight: 1
---

The Key Vault connector reads certificate metadata. The certificate inventory
playbook is the only run shown: the secret-rotation runs on this box all
carried errors, so no rotation is claimed.

The connector's Configurations tab with the Azure Key Vault v2 Lab configuration
selected.

<!-- step: ev01-01-configuration -->
![key-vault-01-configuration](key-vault-01-configuration.png?height=600px)

The KV Certificate Inventory run, FINISHED, from the executed logs.

<!-- step: ev01-04-usecase-run -->
![key-vault-04-usecase-run](key-vault-04-usecase-run.png?height=600px)

The OUTPUT pane of the List Certificates step, the live certificate metadata
the connector read.

<!-- step: ev01-05-step-output -->
![key-vault-05-step-output](key-vault-05-step-output.png?height=600px)
