locals {
  common_tags = {
    environment = var.environment
    service     = var.service_name
    managed_by  = "terraform"
  }
}

resource "terraform_data" "workload_descriptor" {
  input = {
    name = "${var.service_name}-${var.environment}"
    tags = local.common_tags
  }
}

output "workload_name" {
  value = terraform_data.workload_descriptor.output.name
}
