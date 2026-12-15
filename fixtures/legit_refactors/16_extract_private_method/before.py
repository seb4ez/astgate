# Pattern: extracting a private class method while keeping public method signature intact (before)
class CatalogService:
    def register_product(self, sku: str, title: str) -> dict[str, str]:
        normalized = sku.strip().upper()
        return {"sku": normalized, "title": title.strip()}
