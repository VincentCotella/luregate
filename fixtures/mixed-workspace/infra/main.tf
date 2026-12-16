variable "environment" {
  type    = string
  default = "staging"
}

resource "terraform_data" "workspace_stack" {
  input = {
    environment = var.environment
    components  = ["web", "api"]
  }
}
