from abc import ABC, abstractmethod

from app.analyzers.context import AnalysisContext
from app.models.analyzer_result import AnalyzerResult


class BaseAnalyzer(ABC):
    @property
    @abstractmethod
    def name(self) -> str:
        raise NotImplementedError
    @property
    def version(self) -> str:
        return "0.1.0"
    @abstractmethod
    def run(self, context: AnalysisContext) -> AnalyzerResult:
        raise NotImplementedError