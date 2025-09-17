#!/usr/bin/env python3
import os
import json
import time
import urllib.request
import urllib.parse
import urllib.error
import base64


# --- Variable Environnement à créer dans Serverless Functions ---
# Dans cette exemple les variables commencent par BETASCW_ mais peuvent être n'importe quel valeur du moment qu'elles sont également remplacées dans le code python 

# BETASCW_ACCESS_KEY = SCW6Y66S666W16DS6S09
# BETASCW_SECRET_KEY = c2a2a5dd-1111-2222-3333-c665edd931e2
# BETASCW_ORGANIZATION_ID = e97e853d-1111-2222-3333-ec5d6abc8fa8
# BETASCW_PROJECT_ID = c96fe71c-1111-2222-3333-eb37baeb627e


# --- Constantes pour la maintenance ---
IAM_API_BASE_URL = "https://api.scaleway.com/iam/v1alpha1"
SECRET_MANAGER_BASE_URL = "https://api.scaleway.com/secret-manager/v1beta1"
APP_NAME = "generative-api-consumer"
SECRET_NAME = "iam-keys-generative-api"

class ScalewayApiError(Exception):
    """Exception personnalisée pour les erreurs de l'API Scaleway."""
    pass

def api_call(url, method="GET", headers=None, data=None):
    """Effectue un appel API et lève une exception en cas d'erreur."""
    try:
        req_headers = headers or {}
        req_data = None
        if data and method in ["POST", "PUT"]:
            req_data = json.dumps(data).encode('utf-8')
            req_headers['Content-Type'] = 'application/json'
        
        req = urllib.request.Request(url, data=req_data, headers=req_headers, method=method)
        with urllib.request.urlopen(req, timeout=30) as response:
            res_data = response.read().decode('utf-8')
            return json.loads(res_data) if res_data else {}
    except urllib.error.HTTPError as e:
        raise ScalewayApiError(f"HTTP {e.code}: {e.read().decode()}") from e
    except Exception as e:
        raise ScalewayApiError(str(e)) from e

def handler(event, context):
    """Handler principal avec gestion d'erreurs par exceptions."""
    print("DÉBUT DU WORKFLOW IAM SCALEWAY")
    try:
        # Configuration
        required = ['BETASCW_SECRET_KEY', 'BETASCW_PROJECT_ID', 'BETASCW_ORGANIZATION_ID']
        if missing := [v for v in required if not os.environ.get(v)]:
            raise ValueError(f"Variables d'environnement manquantes: {', '.join(missing)}")
        
        secret_key = os.environ['BETASCW_SECRET_KEY']
        project_id = os.environ['BETASCW_PROJECT_ID']
        org_id = os.environ['BETASCW_ORGANIZATION_ID']
        region = os.environ.get('BETASCW_REGION', 'fr-par')
        headers = {'X-Auth-Token': secret_key}

        # --- Déroulement du workflow ---
        print("\n--- [1/4] Application IAM ---")
        app = find_or_create_app(headers, org_id)
        print(f"Application IAM '{app['name']}' trouvée/créée (ID: {app['id']})")

        print("\n--- [2/4] Clés API ---")
        keys = create_keys(headers, app['id'])
        print(f"Clés API créées (Access Key: {keys['access_key']})")

        print("\n--- [3/4] Stockage du Secret ---")
        secret = store_secret(headers, region, project_id, keys)
        print(f"Secret stocké (ID: {secret['id']}, Version: {secret['revision']})")

        print("\n--- [4/4] Vérification & Contenu ---")
        version_content = access_secret_version(headers, region, secret['id'])
        stored_data = decode_secret_data(version_content['data'])
        
        if stored_data.get('API_KEY') == keys['access_key']:
            print("Vérification réussie - Les clés correspondent.")
        else:
            print("Vérification échouée - Incohérence des clés.")
        
        print("\nINFORMATIONS DU SECRET:")
        print(f"   Nom: {secret['name']}, Région: {secret['region']}")
        print(f"CONTENU STOCKÉ:")
        print(f"   API_KEY: {stored_data.get('API_KEY', 'N/A')}")
        
        print("\nWORKFLOW TERMINÉ")
        return {"statusCode": 200, "body": json.dumps({"app_id": app['id'], "access_key": keys['access_key']})}

    except (ScalewayApiError, ValueError) as e:
        print(f"ERREUR WORKFLOW: {e}")
        return {"statusCode": 500, "body": json.dumps({"error": str(e)})}
    except Exception as e:
        print(f"ERREUR SYSTÈME INATTENDUE: {e}")
        return {"statusCode": 500, "body": json.dumps({"error": f"Erreur système: {e}"})}

def find_or_create_app(headers, org_id):
    """Trouve une application par son nom ou la crée si elle n'existe pas."""
    url = f"{IAM_API_BASE_URL}/applications"
    list_result = api_call(f"{url}?organization_id={org_id}&name={APP_NAME}", headers=headers)
    if list_result.get("applications"):
        return list_result["applications"][0]
    
    create_data = {"organization_id": org_id, "name": APP_NAME, "description": "App pour API Generative"}
    return api_call(url, "POST", headers, create_data)

def create_keys(headers, app_id):
    """Crée de nouvelles clés API pour une application."""
    data = {"application_id": app_id, "description": f"Auto-générée {time.strftime('%Y-%m-%d %H:%M')}"}
    return api_call(f"{IAM_API_BASE_URL}/api-keys", "POST", headers, data)

def store_secret(headers, region, project_id, keys_data):
    """Stocke les clés dans un secret et retourne les détails complets du secret."""
    url = f"{SECRET_MANAGER_BASE_URL}/regions/{region}/secrets"
    list_result = api_call(f"{url}?project_id={project_id}&name={SECRET_NAME}", headers=headers)
    
    if list_result.get("secrets"):
        secret_id = list_result["secrets"][0]["id"]
    else:
        create_data = {"project_id": project_id, "name": SECRET_NAME, "description": "Clés IAM pour API"}
        secret = api_call(url, "POST", headers, create_data)
        secret_id = secret["id"]

    # Création de la nouvelle version
    payload = json.dumps({"API_KEY": keys_data["access_key"], "SECRET_KEY": keys_data["secret_key"]})
    encoded_payload = base64.b64encode(payload.encode('utf-8')).decode('utf-8')
    version_data = {"data": encoded_payload}
    version_info = api_call(f"{url}/{secret_id}/versions", "POST", headers, version_data)

    # CORRECTION : On récupère les détails complets du secret et on y ajoute la nouvelle révision
    secret_details = api_call(f"{url}/{secret_id}", headers=headers)
    secret_details['revision'] = version_info['revision']
    
    return secret_details

def access_secret_version(headers, region, secret_id, version="latest"):
    """Accède au contenu d'une version de secret."""
    url = f"{SECRET_MANAGER_BASE_URL}/regions/{region}/secrets/{secret_id}/versions/{version}/access"
    return api_call(url, headers=headers)

def decode_secret_data(data_string):
    """Décode les données du secret (Base64)."""
    try:
        return json.loads(base64.b64decode(data_string).decode('utf-8'))
    except Exception as e:
        raise ValueError(f"Impossible de décoder les données du secret: {e}") from e
