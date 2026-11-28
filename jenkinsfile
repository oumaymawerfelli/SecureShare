
pipeline {
    agent any

    stages {

        stage('Checkout') {
            steps {
                echo 'Checking the code...'
                checkout scm
            }
        }

        stage('Build') {
            steps {
                echo 'Building the code...'
                sh 'mvn clean package -DskipTests'
            }
        }

        stage('Test') {
            steps {
                echo 'Testing the code...'
                sh 'mvn test'
            }
        }

        stage('Docker Compose Build') {
            steps {
                echo 'Building Docker images...'
                sh 'docker compose build'
            }
        }

        stage('Deploy') {
            steps {
                echo 'Deploying the application...'
                sh 'docker compose up -d'
            }
        }
    }
}
