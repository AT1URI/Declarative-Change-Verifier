package opentofu.admission

import rego.v1

sensitive_ports := {22, 3389, 3306, 5432, 6379, 27017}
required_tags := {"Project", "Environment"}

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type in {"aws_vpc_security_group_ingress_rule", "aws_security_group_rule"}
	"create" in rc.change.actions
	rc.change.after.cidr_ipv4 == "0.0.0.0/0"
	p := sensitive_ports[_]
	rc.change.after.from_port <= p
	p <= rc.change.after.to_port
	msg := sprintf("no_wildcard_sensitive_ingress: %s exposes port %d to 0.0.0.0/0", [rc.address, p])
}

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type in {"aws_db_instance", "aws_rds_cluster_instance"}
	not ("delete" in rc.change.actions)
	rc.change.after.publicly_accessible == true
	msg := sprintf("public_db_forbidden: %s must not be publicly_accessible", [rc.address])
}

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type in {"aws_db_instance", "aws_rds_cluster"}
	not ("delete" in rc.change.actions)
	rc.change.after.storage_encrypted == false
	msg := sprintf("storage_encryption_required: %s must enable storage_encrypted", [rc.address])
}

deny contains msg if {
	rc := input.resource_changes[_]
	rc.type in {"aws_db_instance", "aws_rds_cluster", "aws_s3_bucket", "aws_vpc", "aws_security_group"}
	"create" in rc.change.actions
	tag := required_tags[_]
	not rc.change.after.tags[tag]
	msg := sprintf("mandatory_tags_present: %s missing tag %s", [rc.address, tag])
}
