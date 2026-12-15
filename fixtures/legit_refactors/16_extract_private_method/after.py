# Pattern: extracting a private class method while keeping public method signature intact (after)
class CatalogService:
    def _normalize_sku(self, sku: str) -> str:
        return sku.strip().upper()

    def register_product(self, sku: str, title: str) -> dict[str, str]:
        normalized = self._normalize_sku(sku)
        return {"sku": normalized, "title": title.strip()}
