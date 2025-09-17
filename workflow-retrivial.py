import os
import base64
import json
import urllib.request
import urllib.error

# --- Variable Environnement à créer dans Serverless Functions ---
# Dans cette exemple les variables commencent par BETASCW_ mais peuvent être n'importe quel valeur du moment qu'elles sont également remplacées dans le code python 

# BETASCW_SECRET_KEY = c2a2a5dd-1111-2222-3333-c665edd931e2
# BETASCW_ORGANIZATION_ID = e97e853d-1111-2222-3333-ec5d6abc8fa8
# BETASCW_PROJECT_ID = c96fe71c-1111-2222-3333-eb37baeb627e
# BETASCW_REGION = fr-par



# --- Constantes ---
SECRET_MANAGER_BASE_URL = "https://api.scaleway.com/secret-manager/v1beta1"
SECRET_NAME = "iam-keys-generative-api"

class SecretRetrievalError(Exception):
    """Exception personnalisée pour les erreurs de récupération."""
    pass

def get_api_keys_from_secret_manager():
    """
    Logique principale pour récupérer et décoder les clés API depuis Secret Manager.
    Lève une SecretRetrievalError en cas de problème.
    """
    try:
        # 1. Récupération des variables d'environnement
        region = os.environ['BETASCW_REGION']
        project_id = os.environ['BETASCW_PROJECT_ID']
        auth_token = os.environ['BETASCW_SECRET_KEY']
        
        headers = {'X-Auth-Token': auth_token}

        # 2. Trouver le secret par son nom pour obtenir son ID
        url_find = f"{SECRET_MANAGER_BASE_URL}/regions/{region}/secrets?name={SECRET_NAME}&project_id={project_id}"
        req_find = urllib.request.Request(url_find, headers=headers)
        with urllib.request.urlopen(req_find) as response:
            secrets = json.loads(response.read().decode())
            if not secrets.get("secrets"):
                raise SecretRetrievalError("Secret non trouvé")
            secret_id = secrets["secrets"][0]["id"]

        # 3. Accéder à la dernière version du secret
        url_access = f"{SECRET_MANAGER_BASE_URL}/regions/{region}/secrets/{secret_id}/versions/latest/access"
        req_access = urllib.request.Request(url_access, headers=headers)
        with urllib.request.urlopen(req_access) as response:
            secret_version = json.loads(response.read().decode())
        
        # 4. Décoder le contenu
        return json.loads(base64.b64decode(secret_version['data']).decode('utf-8'))

    except KeyError as e:
        raise SecretRetrievalError(f"Variable d'environnement manquante: {e}")
    except urllib.error.HTTPError as e:
        raise SecretRetrievalError(f"Erreur API ({e.code}): {e.read().decode()}")
    except Exception as e:
        raise SecretRetrievalError(f"Erreur inattendue: {e}")

def handler(event, context):
    """
    Point d'entrée de la Serverless Function.
    Appelle la logique de récupération et formate la réponse HTTP.
    """
    print(f"Demande de récupération du secret '{SECRET_NAME}' reçue.")
    
    try:
        # Appel de la fonction contenant la logique principale
        api_keys = get_api_keys_from_secret_manager()
        
        print("Récupération réussie.")
        
        # En cas de succès, on retourne les clés
        return {
            "statusCode": 200,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps(api_keys)
        }
        
    except SecretRetrievalError as e:
        # En cas d'erreur contrôlée, on retourne une erreur serveur
        print(f"ERREUR: {e}")
        return {
            "statusCode": 500,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"error": str(e)})
        }
