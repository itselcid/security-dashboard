
import os
import docker

NGINX_CONTAINER = os.environ.get("NGINX_CONTAINER", "nginx_server")


class NginxService:
    def __init__(self, container_name: str = None):
        self.container_name = container_name or NGINX_CONTAINER
        try:
            self.docker_client = docker.from_env()
        except Exception as e:
            print(f"Warning: Could not connect to Docker: {e}")
            self.docker_client = None
    
    def reload(self) -> bool:
        """Trigger nginx reload via Docker."""
        if not self.docker_client:
            print("Docker client not available")
            return False
        
        try:
            container = self.docker_client.containers.get(self.container_name)
            container.exec_run("nginx -s reload")
            print(f"Nginx reloaded successfully")
            return True
        except Exception as e:
            print(f"Error reloading nginx: {e}")
            return False
