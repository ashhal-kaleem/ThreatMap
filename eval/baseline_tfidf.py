from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import linear_kernel


def tfidf_scores(sentences, technique_texts):
    vectorizer = TfidfVectorizer(
        stop_words="english", ngram_range=(1, 2), sublinear_tf=True
    )
    vectorizer.fit(technique_texts + sentences)
    return linear_kernel(
        vectorizer.transform(sentences), vectorizer.transform(technique_texts)
    )