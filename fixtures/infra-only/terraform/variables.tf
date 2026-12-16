variable "environment" {
  description = "Synthetic deployment environment label"
  type        = string
  default     = "staging"
}

variable "service_name" {
  description = "Logical workload identifier"
  type        = string
  default     = "edge-gateway"
}
