from sklearn.feature_extraction.text import TfidfVectorizer
from typing import List
import scipy.sparse as sp

class EmailTextVectorizer:
    """
    Wraps sklearn's TfidfVectorizer for email text vectorization.
    Allows extracting numerical representation from preprocessed text strings.
    """
    def __init__(self, max_features: int = 1000, ngram_range: tuple = (1, 2)):
        self.vectorizer = TfidfVectorizer(max_features=max_features, ngram_range=ngram_range)
        
    def fit(self, texts: List[str]) -> "EmailTextVectorizer":
        """
        Fits the TF-IDF vocabulary on the text corpus.
        """
        self.vectorizer.fit(texts)
        return self
        
    def transform(self, texts: List[str]) -> sp.csr_matrix:
        """
        Transforms texts to a TF-IDF sparse matrix.
        """
        return self.vectorizer.transform(texts)
        
    def fit_transform(self, texts: List[str]) -> sp.csr_matrix:
        """
        Fits and transforms texts to a TF-IDF sparse matrix.
        """
        return self.vectorizer.fit_transform(texts)
        
    def get_feature_names(self) -> List[str]:
        """
        Returns feature names from the TF-IDF representation.
        """
        return list(self.vectorizer.get_feature_names_out())
