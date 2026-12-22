# Esempio completo: allarmi in una regione principale, piu' l'inoltro da us-east-1, dove
# arrivano le chiamate all'endpoint globale di STS (aws sts get-caller-identity senza
# regione, e molti strumenti che "provano" le chiavi rubate).

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.home_region
  default_tags {
    tags = { Project = "canarykeys" }
  }
}

provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"
  default_tags {
    tags = { Project = "canarykeys" }
  }
}

module "alerts" {
  source = "../../modules/alerts"

  name_prefix   = var.name_prefix
  canary_path   = var.canary_path
  alert_email   = var.alert_email
  lambda_zip    = var.lambda_zip
  create_trail  = var.create_trail
  force_destroy = var.force_destroy
}

# Se la regione principale e' gia' us-east-1 l'inoltro non serve (e sarebbe un giro a vuoto).
module "forward_us_east_1" {
  source = "../../modules/forwarder"
  count  = var.home_region == "us-east-1" ? 0 : 1
  providers = {
    aws = aws.us_east_1
  }

  name_prefix   = var.name_prefix
  home_bus_arn  = module.alerts.event_bus_arn
  event_pattern = module.alerts.event_pattern
}
